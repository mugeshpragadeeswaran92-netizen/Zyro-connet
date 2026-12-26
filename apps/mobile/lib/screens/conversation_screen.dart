import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;
import '../services/api_client.dart';
import '../services/native_crypto.dart';
import '../services/scam_shield.dart';
import '../services/secure_store.dart';

/// V2.3 Hardened Encrypted Conversation View (Private & Group Chats).
/// - Uses canonical V2.3 group message AAD (`zyro-group-msg-aad-v1`).
/// - Distinguishes transient network/5xx/429 failures from permanent API rejections.
/// - Preserves composer contents untouched on permanent rejections or storage failures.
/// - Validates server ACKs (id, clientMessageId, conversationId).
/// - Deduplicates in-flight submissions and stops retrying stale-epoch messages automatically.
class ConversationScreen extends StatefulWidget {
  final ZyroApiClient api;
  final Map<String, dynamic> conversation;
  final Map<String, dynamic> currentUser;

  const ConversationScreen({
    super.key,
    required this.api,
    required this.conversation,
    required this.currentUser,
  });

  @override
  State<ConversationScreen> createState() => _ConversationScreenState();
}

class _ConversationScreenState extends State<ConversationScreen> {
  final ZyroSecureKeyStore _store = ZyroSecureKeyStore();
  late final ZyroNativeCrypto _crypto = ZyroNativeCrypto(_store);
  final TextEditingController _composer = TextEditingController();
  final TextEditingController _searchCtrl = TextEditingController();
  final Set<String> _inFlightClientIds = <String>{};

  List<Map<String, dynamic>> _messages = [];
  Map<String, String> _decryptedText = {};
  List<Map<String, dynamic>> _outboxForConv = [];
  Map<String, dynamic>? _replyTo;
  bool _loading = true;
  bool _sending = false;
  bool _showSearch = false;
  bool _peerKeyChanged = false;
  String? _pqcBlockedReason;
  String? _error;
  String _cryptoBackend = 'Checking native crypto...';

  bool get _isGroup =>
      widget.conversation['type'] == 'GROUP' ||
      widget.conversation['type'] == 'COMMUNITY_ANNOUNCEMENT';

  String get _convId => widget.conversation['id'].toString();
  int get _groupEpoch => (widget.conversation['groupEpoch'] as num?)?.toInt() ?? 1;

  List<RecipientDevice> get _memberDevices {
    final out = <RecipientDevice>[];
    final members = widget.conversation['members'] as List<dynamic>? ?? [];
    for (final m in members) {
      final user = m['user'] as Map<String, dynamic>?;
      final uid = (m['userId'] ?? user?['id'] ?? '').toString();
      final devices = user?['devices'] as List<dynamic>? ?? [];
      for (final d in devices) {
        final pub = d['identityKeyPub']?.toString() ?? '';
        if (ZyroNativeCrypto.isValidPublicP256Jwk(pub)) {
          out.add(RecipientDevice(userId: uid, deviceId: d['id'].toString(), identityKeyPub: pub));
        }
      }
    }
    return out;
  }

  RecipientDevice? get _peerDevice {
    final myId = widget.currentUser['id'].toString();
    for (final d in _memberDevices) {
      if (d.userId != myId) return d;
    }
    return null;
  }

  @override
  void initState() {
    super.initState();
    _initAndLoad();
  }

  @override
  void dispose() {
    _composer.dispose();
    _searchCtrl.dispose();
    super.dispose();
  }

  Future<void> _initAndLoad() async {
    final info = await _crypto.platformInfo();
    final caps = await _crypto.getSecurityCapabilities();
    final level = caps['masterKeySecurityLevel'] ?? 'UNKNOWN';
    if (mounted) {
      setState(() => _cryptoBackend = '$info [keySecurity=$level]');
    }
    await _ensurePeerKeyTofu();
    await _loadMessagesAndOutbox();
    try {
      await widget.api.markConversationRead(_convId);
    } catch (_) {}
  }

  Future<void> _ensurePeerKeyTofu() async {
    if (_isGroup) return;
    final peer = _peerDevice;
    if (peer == null) return;
    try {
      final changed = await _crypto.checkAndRecordPeerFingerprint(peer.deviceId, peer.identityKeyPub);
      if (mounted && changed) {
        setState(() => _peerKeyChanged = true);
      }
    } on SecureStorageException catch (e) {
      if (mounted) setState(() => _error = 'Secure storage error verifying peer key: ${e.message}');
    }
  }

  Future<void> _loadMessagesAndOutbox() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final policy = await widget.api.getConversationPolicy(_convId);
      final blockReason = ZyroNativeCrypto.evaluatePolicyCompatibility(policy);
      final rawMsgs = await widget.api.getMessages(_convId);
      final msgs = rawMsgs.cast<Map<String, dynamic>>();

      if (_isGroup && blockReason == null) {
        try {
          final envelopes = await widget.api.getGroupKeys(_convId, _groupEpoch);
          for (final env in envelopes) {
            final senderDeviceId = env['senderDeviceId'].toString();
            final cached = await _crypto.getStoredSenderKeyBase64(_convId, _groupEpoch, senderDeviceId);
            if (cached == null) {
              await _crypto.unwrapAndStoreGroupSenderKey(
                conversationId: _convId,
                epoch: _groupEpoch,
                senderDeviceId: senderDeviceId,
                senderPublicKeyJwk: env['senderPublicKeyJwk'].toString(),
                wrappedKey: env['wrappedKey'].toString(),
                wrapIv: env['wrapIv'].toString(),
              );
            }
          }
        } catch (e) {
          if (e is SecureStorageException && mounted) {
            setState(() => _error = 'Secure storage failure caching group key: ${e.message}');
          }
        }
      }

      final decrypted = <String, String>{};
      final peerPub = _peerDevice?.identityKeyPub;
      for (final m in msgs) {
        final id = m['id'].toString();
        if (m['deletedForEveryone'] == true) {
          decrypted[id] = 'This message was deleted.';
          continue;
        }
        if (m['isEncrypted'] != true) {
          decrypted[id] = (m['plaintextContent'] ?? '').toString();
          continue;
        }
        final proto = (m['protocol'] ?? '').toString();
        if (proto == 'zyro-hybrid-xwing-hkdf384-aes256gcm-v2.5' ||
            proto == 'MLS_256_XWING_AES256GCM_SHA256_MLDSA65') {
          decrypted[id] = '[CLASSICAL — NOT ALLOWED: Encrypted with $proto; native mobile PQC/MLS bindings unavailable on this device]';
          continue;
        }
        if (blockReason != null) {
          decrypted[id] = '[CLASSICAL — NOT ALLOWED under HYBRID_PQ_REQUIRED security policy]';
          continue;
        }
        final ct = (m['ciphertext'] ?? '').toString();
        final iv = (m['iv'] ?? '').toString();
        try {
          if (_isGroup || proto == groupE2eeProtocol) {
            final epoch = (m['groupEpoch'] as num?)?.toInt() ?? _groupEpoch;
            final senderDev = (m['senderDeviceId'] ?? '').toString();
            final clientMsgId = (m['clientMessageId'] ?? id).toString();
            final envVer = (m['envelopeVersion'] as num?)?.toInt() ?? 2;
            final sk = await _crypto.getStoredSenderKeyBase64(_convId, epoch, senderDev);
            if (sk == null) {
              decrypted[id] = '[Decryption unavailable — missing sender key for epoch $epoch]';
            } else {
              decrypted[id] = await _crypto.decryptGroupMessage(
                ciphertext: ct,
                iv: iv,
                senderKeyBase64: sk,
                conversationId: _convId,
                senderDeviceId: senderDev,
                epoch: epoch,
                clientMessageId: clientMsgId,
                protocol: proto.isEmpty ? groupE2eeProtocol : proto,
                envelopeVersion: envVer,
                allowLegacyV20NoAad: false,
              );
            }
          } else {
            decrypted[id] = await _crypto.decryptDirectMessage(
              ciphertext: ct,
              iv: iv,
              conversationId: _convId,
              protocol: proto,
              peerPublicJwkString: peerPub,
            );
          }
        } catch (e) {
          decrypted[id] = '[Unable to decrypt / authentication failed: $e]';
        }
      }

      List<Map<String, dynamic>> convOutbox = [];
      try {
        final allOutbox = await _store.loadOutbox();
        convOutbox = allOutbox.where((o) => o['conversationId'] == _convId).toList();
      } on SecureStorageException catch (e) {
        if (mounted) setState(() => _error = 'Outbox integrity/storage error: ${e.message}');
      }

      if (mounted) {
        setState(() {
          _pqcBlockedReason = blockReason;
          _messages = msgs;
          _decryptedText = decrypted;
          _outboxForConv = convOutbox;
        });
      }
    } catch (e) {
      if (mounted) setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  String _makeClientMessageId() => 'mob_${DateTime.now().microsecondsSinceEpoch}_${_messages.length}';

  bool _isTransientError(Object e) {
    if (e is ZyroApiException) return e.isTransient;
    return e is SocketException || e is TimeoutException || e is http.ClientException;
  }

  Future<void> _sendMessage() async {
    if (_pqcBlockedReason != null) {
      if (mounted) setState(() => _error = _pqcBlockedReason);
      return;
    }
    final text = _composer.text.trim();
    if (text.isEmpty || _sending) return;

    final clientMessageId = _makeClientMessageId();
    if (_inFlightClientIds.contains(clientMessageId)) return;

    setState(() {
      _sending = true;
      _error = null;
    });
    _inFlightClientIds.add(clientMessageId);

    EncryptedEnvelope env;
    try {
      if (_isGroup) {
        final myDev = widget.api.deviceId ?? '';
        var senderKey = await _crypto.getStoredSenderKeyBase64(_convId, _groupEpoch, myDev);
        if (senderKey == null) {
          final created = await _crypto.createAndWrapGroupSenderKey(
            conversationId: _convId,
            epoch: _groupEpoch,
            senderDeviceId: myDev,
            recipients: _memberDevices,
          );
          await widget.api.distributeGroupKeys(
            conversationId: _convId,
            epoch: _groupEpoch,
            senderPublicKeyJwk: created['senderPublicKeyJwk'].toString(),
            envelopes: (created['envelopes'] as List).cast<Map<String, String>>(),
          );
          senderKey = created['senderKeyBase64'].toString();
        }
        env = await _crypto.encryptGroupMessage(
          plaintext: text,
          senderKeyBase64: senderKey,
          conversationId: _convId,
          senderDeviceId: myDev,
          epoch: _groupEpoch,
          clientMessageId: clientMessageId,
        );
      } else {
        final peer = _peerDevice;
        if (peer == null) {
          throw StateError('Peer device has no valid EC P-256 public identity key registered.');
        }
        env = await _crypto.encryptDirectMessage(
          plaintext: text,
          conversationId: _convId,
          peerPublicJwkString: peer.identityKeyPub,
        );
      }
    } catch (e) {
      _inFlightClientIds.remove(clientMessageId);
      if (mounted) {
        setState(() {
          _error = 'Encryption/storage failed (message kept in composer): $e';
          _sending = false;
        });
      }
      return;
    }

    try {
      final ack = await widget.api.sendEncryptedMessage(
        conversationId: _convId,
        clientMessageId: clientMessageId,
        ciphertext: env.ciphertext,
        iv: env.iv,
        protocol: env.protocol,
        envelopeVersion: env.envelopeVersion,
        algorithm: env.algorithm,
        groupEpoch: env.groupEpoch,
        replyToMessageId: _replyTo?['id']?.toString(),
      );
      ZyroApiClient.validateMessageAck(
        ack,
        expectedConversationId: _convId,
        expectedClientMessageId: clientMessageId,
      );
      // Clear composer ONLY after verified server ACK
      _composer.clear();
      _replyTo = null;
      await _loadMessagesAndOutbox();
    } catch (e) {
      if (_isTransientError(e)) {
        // Queue ONLY retryable transient failures into crash-safe integrity-verified outbox
        final backoff = ZyroSecureKeyStore.computeRetryBackoff(0);
        try {
          await _store.enqueueOutbox({
            'conversationId': _convId,
            'clientMessageId': clientMessageId,
            'ciphertext': env.ciphertext,
            'iv': env.iv,
            'protocol': env.protocol,
            'envelopeVersion': env.envelopeVersion,
            'algorithm': env.algorithm,
            if (env.groupEpoch != null) 'groupEpoch': env.groupEpoch,
            if (_replyTo != null) 'replyToMessageId': _replyTo!['id'].toString(),
            'queuedAt': DateTime.now().toIso8601String(),
            'nextRetryAt': DateTime.now().add(backoff).toIso8601String(),
            'retryCount': 0,
            'status': 'queued',
            'localPreview': base64Encode(utf8.encode(text)),
          });
          _composer.clear();
          _replyTo = null;
          if (mounted) {
            setState(() => _error = 'Transient network error — queued in integrity-verified outbox.');
          }
          await _loadMessagesAndOutbox();
        } on SecureStorageException catch (se) {
          // Fail closed: keep message in composer when secure storage cannot persist outbox!
          if (mounted) {
            setState(() => _error = 'Outbox persistence failed (message kept in composer): ${se.message}');
          }
        }
      } else {
        // Permanent rejection (400/401/403/404/409/422 or invalid ACK): DO NOT queue; preserve composer!
        final isEpoch = e is ZyroApiException && e.isStaleEpoch;
        if (mounted) {
          setState(() {
            _error = isEpoch
                ? 'Group epoch changed — refresh conversation and resend (composer preserved).'
                : 'Message rejected by server (composer preserved): $e';
          });
        }
      }
    } finally {
      _inFlightClientIds.remove(clientMessageId);
      if (mounted) setState(() => _sending = false);
    }
  }

  Future<void> _flushOutbox() async {
    List<Map<String, dynamic>> pending;
    try {
      pending = await _store.loadOutbox();
    } on SecureStorageException catch (e) {
      if (mounted) setState(() => _error = 'Cannot read outbox: ${e.message}');
      return;
    }

    final now = DateTime.now();
    for (final item in pending.where((o) => o['conversationId'] == _convId)) {
      final status = item['status']?.toString() ?? 'queued';
      if (status == 'stale_epoch' || status == 'failed_permanent') continue;
      final retryCount = (item['retryCount'] as num?)?.toInt() ?? 0;
      if (retryCount >= ZyroSecureKeyStore.maxOutboxRetries) {
        await _store.updateOutboxItem(item['clientMessageId'].toString(), {
          'status': 'failed_permanent',
          'lastError': 'Max retries exceeded',
        });
        continue;
      }
      final nextRetry = DateTime.tryParse(item['nextRetryAt']?.toString() ?? '');
      if (nextRetry != null && nextRetry.isAfter(now)) continue;

      final cid = item['clientMessageId'].toString();
      if (_inFlightClientIds.contains(cid)) continue;
      _inFlightClientIds.add(cid);

      try {
        final ack = await widget.api.sendEncryptedMessage(
          conversationId: item['conversationId'].toString(),
          clientMessageId: cid,
          ciphertext: item['ciphertext'].toString(),
          iv: item['iv'].toString(),
          protocol: item['protocol'].toString(),
          envelopeVersion: (item['envelopeVersion'] as num?)?.toInt() ?? 2,
          algorithm: item['algorithm']?.toString(),
          groupEpoch: (item['groupEpoch'] as num?)?.toInt(),
          replyToMessageId: item['replyToMessageId']?.toString(),
        );
        ZyroApiClient.validateMessageAck(
          ack,
          expectedConversationId: _convId,
          expectedClientMessageId: cid,
        );
        await _store.removeOutbox(cid);
      } catch (e) {
        if (e is ZyroApiException && e.isStaleEpoch) {
          // Stop retrying stale group-epoch messages immediately
          await _store.updateOutboxItem(cid, {
            'status': 'stale_epoch',
            'lastError': e.message,
          });
        } else if (!_isTransientError(e)) {
          await _store.updateOutboxItem(cid, {
            'status': 'failed_permanent',
            'lastError': e.toString(),
          });
        } else {
          final nextCount = retryCount + 1;
          final backoff = ZyroSecureKeyStore.computeRetryBackoff(nextCount);
          await _store.updateOutboxItem(cid, {
            'status': 'queued',
            'retryCount': nextCount,
            'nextRetryAt': DateTime.now().add(backoff).toIso8601String(),
            'lastError': e.toString(),
          });
        }
      } finally {
        _inFlightClientIds.remove(cid);
      }
    }
    await _loadMessagesAndOutbox();
  }

  String _formatOutboxLabel(Map<String, dynamic> q) {
    final status = q['status']?.toString() ?? 'queued';
    final retries = (q['retryCount'] as num?)?.toInt() ?? 0;
    switch (status) {
      case 'stale_epoch':
        return '⚠️ stale epoch — discard & re-encrypt';
      case 'failed_permanent':
        return '❌ failed permanently';
      default:
        return '🕒 queued (retry $retries/${ZyroSecureKeyStore.maxOutboxRetries})';
    }
  }

  @override
  Widget build(BuildContext context) {
    final title = (widget.conversation['title'] ?? 'Direct Encrypted Chat').toString();
    final query = _searchCtrl.text.trim().toLowerCase();
    final visible = query.isEmpty
        ? _messages
        : _messages.where((m) {
            final text = (_decryptedText[m['id'].toString()] ?? '').toLowerCase();
            return text.contains(query);
          }).toList();

    return Scaffold(
      appBar: AppBar(
        title: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(title, style: const TextStyle(fontSize: 16)),
            Text(
              _isGroup ? 'Group E2EE • Epoch $_groupEpoch • AAD v1' : 'Direct E2EE • P-256 AES-256-GCM',
              style: const TextStyle(fontSize: 11, color: Color(0xFF00D4FF)),
            ),
          ],
        ),
        actions: [
          IconButton(
            icon: Icon(_showSearch ? Icons.close : Icons.search),
            onPressed: () => setState(() {
              _showSearch = !_showSearch;
              if (!_showSearch) _searchCtrl.clear();
            }),
          ),
          if (_outboxForConv.isNotEmpty)
            IconButton(
              icon: const Icon(Icons.sync, color: Color(0xFFFFC107)),
              tooltip: 'Sync ${_outboxForConv.length} queued message(s)',
              onPressed: _flushOutbox,
            ),
          IconButton(icon: const Icon(Icons.refresh), onPressed: _loadMessagesAndOutbox),
        ],
      ),
      body: Column(
        children: [
          if (_peerKeyChanged)
            Container(
              width: double.infinity,
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
              color: const Color(0xFF662200),
              child: const Text(
                '⚠️ Security warning: Peer device identity key changed! Verify safety numbers before sharing sensitive information.',
                style: TextStyle(fontSize: 12, color: Colors.amberAccent),
              ),
            ),
          Container(
            width: double.infinity,
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
            color: const Color(0xFF0F1F3D),
            child: Text(
              'Crypto: $_cryptoBackend (static ECDH — NO Double Ratchet FS/PCS)',
              style: const TextStyle(fontSize: 10, color: Color(0xFFBFE8FF)),
            ),
          ),
          if (_showSearch)
            Padding(
              padding: const EdgeInsets.all(8),
              child: TextField(
                controller: _searchCtrl,
                onChanged: (_) => setState(() {}),
                decoration: const InputDecoration(
                  hintText: 'Search decrypted messages...',
                  prefixIcon: Icon(Icons.search),
                  border: OutlineInputBorder(),
                  isDense: true,
                ),
              ),
            ),
          if (_pqcBlockedReason != null)
            Container(
              width: double.infinity,
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
              color: const Color(0xFF7F1D1D),
              child: Text(
                _pqcBlockedReason!,
                style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600, color: Colors.white),
              ),
            ),
          if (_error != null)
            Container(
              width: double.infinity,
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
              color: const Color(0xFF4A1818),
              child: Text(_error!, style: const TextStyle(fontSize: 11, color: Colors.redAccent)),
            ),
          Expanded(
            child: _loading
                ? const Center(child: CircularProgressIndicator())
                : visible.isEmpty && _outboxForConv.isEmpty
                    ? const Center(child: Text('No messages yet.'))
                    : ListView.builder(
                        padding: const EdgeInsets.all(12),
                        itemCount: visible.length + _outboxForConv.length,
                        itemBuilder: (_, idx) {
                          if (idx >= visible.length) {
                            final q = _outboxForConv[idx - visible.length];
                            final preview = q['localPreview'] != null
                                ? utf8.decode(base64Decode(q['localPreview'].toString()))
                                : 'Queued encrypted message';
                            return Align(
                              alignment: Alignment.centerRight,
                              child: GestureDetector(
                                onLongPress: () => _discardOutboxItem(q['clientMessageId'].toString()),
                                child: Container(
                                  margin: const EdgeInsets.symmetric(vertical: 4),
                                  padding: const EdgeInsets.all(10),
                                  decoration: BoxDecoration(
                                    color: q['status'] == 'stale_epoch' || q['status'] == 'failed_permanent'
                                        ? const Color(0xFF5A1F1F)
                                        : const Color(0xFF334155),
                                    borderRadius: BorderRadius.circular(14),
                                  ),
                                  child: Column(
                                    crossAxisAlignment: CrossAxisAlignment.end,
                                    children: [
                                      Text(preview, style: const TextStyle(fontSize: 13)),
                                      const SizedBox(height: 3),
                                      Text(
                                        _formatOutboxLabel(q),
                                        style: const TextStyle(fontSize: 10, color: Colors.white70),
                                      ),
                                    ],
                                  ),
                                ),
                              ),
                            );
                          }
                          final m = visible[idx];
                          final id = m['id'].toString();
                          final isMe = m['senderId'] == widget.currentUser['id'];
                          final hasPlain = _decryptedText.containsKey(id);
                          final text = _decryptedText[id] ?? '[Decrypting...]';
                          final scam = (!isMe && hasPlain)
                              ? ZyroOnDeviceScamShield.analyzeMessage(text)
                              : null;
                          final reactions = (m['reactions'] as List<dynamic>? ?? [])
                              .map((r) => (r['emoji'] ?? '').toString())
                              .join(' ');
                          final receipts = m['receipts'] as List<dynamic>? ?? [];
                          final readCount = receipts.where((r) => r['readAt'] != null).length;
                          final deliveredCount = receipts.where((r) => r['deliveredAt'] != null).length;
                          final receiptText = readCount > 0
                              ? 'Read ✓✓'
                              : (deliveredCount > 0 ? 'Delivered ✓✓' : 'Sent ✓');

                          return Align(
                            alignment: isMe ? Alignment.centerRight : Alignment.centerLeft,
                            child: GestureDetector(
                              onLongPress: () => _showMessageActions(m, isMe),
                              child: Container(
                                margin: const EdgeInsets.symmetric(vertical: 4),
                                padding: const EdgeInsets.all(10),
                                constraints: const BoxConstraints(maxWidth: 300),
                                decoration: BoxDecoration(
                                  color: isMe ? const Color(0xFF005599) : const Color(0xFF0F1F3D),
                                  borderRadius: BorderRadius.circular(14),
                                ),
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    if (scam != null && scam.level != 'SAFE' && scam.findings.isNotEmpty) ...[
                                      Container(
                                        margin: const EdgeInsets.only(bottom: 6),
                                        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 5),
                                        decoration: BoxDecoration(
                                          color: scam.level == 'HIGH_RISK'
                                              ? const Color(0xFF7F1D1D)
                                              : const Color(0xFF78350F),
                                          borderRadius: BorderRadius.circular(8),
                                          border: Border.all(
                                            color: scam.level == 'HIGH_RISK'
                                                ? Colors.redAccent
                                                : Colors.amber,
                                          ),
                                        ),
                                        child: Text(
                                          '🛡️ On-Device Scam Shield (${scam.level}): ${scam.findings.first.label}',
                                          style: const TextStyle(
                                            fontSize: 11,
                                            fontWeight: FontWeight.w600,
                                            color: Colors.white,
                                          ),
                                        ),
                                      ),
                                    ],
                                    Text(text, style: const TextStyle(fontSize: 14)),
                                    if (reactions.isNotEmpty) ...[
                                      const SizedBox(height: 4),
                                      Text(reactions, style: const TextStyle(fontSize: 13)),
                                    ],
                                    const SizedBox(height: 4),
                                    Text(
                                      isMe ? receiptText : 'Verified E2EE',
                                      style: const TextStyle(fontSize: 10, color: Colors.white70),
                                    ),
                                  ],
                                ),
                              ),
                            ),
                          );
                        },
                      ),
          ),
          if (_replyTo != null)
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
              color: const Color(0xFF1E293B),
              child: Row(
                children: [
                  Expanded(
                    child: Text(
                      'Replying to: ${_decryptedText[_replyTo!['id'].toString()] ?? ''}',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(fontSize: 12, color: Colors.white70),
                    ),
                  ),
                  IconButton(
                    icon: const Icon(Icons.close, size: 16),
                    onPressed: () => setState(() => _replyTo = null),
                  ),
                ],
              ),
            ),
          SafeArea(
            child: Padding(
              padding: const EdgeInsets.all(8),
              child: Row(
                children: [
                  Expanded(
                    child: TextField(
                      enabled: _pqcBlockedReason == null,
                      controller: _composer,
                      minLines: 1,
                      maxLines: 4,
                      decoration: InputDecoration(
                        hintText: _pqcBlockedReason != null
                            ? 'CLASSICAL — NOT ALLOWED (PQC required)'
                            : 'Write an encrypted message...',
                        border: const OutlineInputBorder(),
                        isDense: true,
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  IconButton.filled(
                    onPressed: (_sending || _pqcBlockedReason != null) ? null : _sendMessage,
                    icon: _sending
                        ? const SizedBox(
                            width: 18,
                            height: 18,
                            child: CircularProgressIndicator(strokeWidth: 2),
                          )
                        : const Icon(Icons.send),
                  ),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }

  Future<void> _discardOutboxItem(String clientMessageId) async {
    try {
      await _store.removeOutbox(clientMessageId);
      await _loadMessagesAndOutbox();
    } on SecureStorageException catch (e) {
      if (mounted) setState(() => _error = e.message);
    }
  }

  Future<void> _showMessageActions(Map<String, dynamic> m, bool isMe) async {
    final id = m['id'].toString();
    await showModalBottomSheet<void>(
      context: context,
      builder: (ctx) => SafeArea(
        child: Wrap(
          children: [
            ListTile(
              leading: const Icon(Icons.reply),
              title: const Text('Reply'),
              onTap: () {
                Navigator.pop(ctx);
                setState(() => _replyTo = m);
              },
            ),
            ListTile(
              leading: const Icon(Icons.thumb_up_outlined),
              title: const Text('React 👍'),
              onTap: () async {
                Navigator.pop(ctx);
                await widget.api.reactToMessage(id, '👍');
                await _loadMessagesAndOutbox();
              },
            ),
            if (isMe)
              ListTile(
                leading: const Icon(Icons.delete_outline, color: Colors.redAccent),
                title: const Text('Delete for everyone'),
                onTap: () async {
                  Navigator.pop(ctx);
                  await widget.api.deleteMessage(id, forEveryone: true);
                  await _loadMessagesAndOutbox();
                },
              ),
          ],
        ),
      ),
    );
  }
}
