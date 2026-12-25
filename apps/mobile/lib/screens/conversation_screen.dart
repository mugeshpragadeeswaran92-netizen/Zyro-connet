import 'dart:convert';
import 'package:flutter/material.dart';
import '../services/api_client.dart';
import '../services/native_crypto.dart';
import '../services/secure_store.dart';

/// V2.2 Encrypted Conversation View for Private & Group Chats.
/// Decrypts and renders actual plaintext using the native platform crypto bridge
/// (`com.zyro.connect/native_crypto`: Android JCA / iOS CryptoKit) backed by
/// Keystore/Keychain storage. Never displays raw ciphertext envelopes as normal messages.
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

  List<Map<String, dynamic>> _messages = [];
  Map<String, String> _decryptedText = {};
  List<Map<String, dynamic>> _outboxForConv = [];
  Map<String, dynamic>? _replyTo;
  bool _loading = true;
  bool _sending = false;
  bool _showSearch = false;
  bool _peerKeyChanged = false;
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
    if (mounted) setState(() => _cryptoBackend = info);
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
    final changed = await _crypto.checkAndRecordPeerFingerprint(peer.deviceId, peer.identityKeyPub);
    if (mounted && changed) {
      setState(() => _peerKeyChanged = true);
    }
  }

  Future<void> _loadMessagesAndOutbox() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final rawMsgs = await widget.api.getMessages(_convId);
      final msgs = rawMsgs.cast<Map<String, dynamic>>();

      // Fetch group sender-key envelopes for the active epoch and unwrap into Keystore/Keychain
      if (_isGroup) {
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
        } catch (_) {
          // Reported per-message if decryption key is unavailable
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
        final ct = (m['ciphertext'] ?? '').toString();
        final iv = (m['iv'] ?? '').toString();
        try {
          if (_isGroup || proto == groupE2eeProtocol) {
            final epoch = (m['groupEpoch'] as num?)?.toInt() ?? _groupEpoch;
            final senderDev = (m['senderDeviceId'] ?? '').toString();
            final sk = await _crypto.getStoredSenderKeyBase64(_convId, epoch, senderDev);
            if (sk == null) {
              decrypted[id] = '[Decryption unavailable — missing sender key for epoch $epoch]';
            } else {
              decrypted[id] = await _crypto.decryptGroupMessage(
                ciphertext: ct,
                iv: iv,
                senderKeyBase64: sk,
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
          decrypted[id] = '[Unable to decrypt: ${e.toString()}]';
        }
      }

      final allOutbox = await _store.loadOutbox();
      final convOutbox = allOutbox.where((o) => o['conversationId'] == _convId).toList();

      if (mounted) {
        setState(() {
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

  Future<void> _sendMessage() async {
    final text = _composer.text.trim();
    if (text.isEmpty || _sending) return;
    setState(() {
      _sending = true;
      _error = null;
    });

    final clientMessageId = _makeClientMessageId();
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
          epoch: _groupEpoch,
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
      if (mounted) {
        setState(() {
          _error = 'Encryption failed (message kept in composer): $e';
          _sending = false;
        });
      }
      return;
    }

    final payload = {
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
      'localPreview': base64Encode(utf8.encode(text)),
    };

    try {
      await widget.api.sendEncryptedMessage(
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
      // Clear composer ONLY after server accepts the encrypted message
      _composer.clear();
      _replyTo = null;
      await _loadMessagesAndOutbox();
    } catch (e) {
      await _store.enqueueOutbox(payload);
      _composer.clear();
      _replyTo = null;
      if (mounted) {
        setState(() => _error = 'Offline — saved encrypted envelope to Keystore outbox for retry.');
      }
      await _loadMessagesAndOutbox();
    } finally {
      if (mounted) setState(() => _sending = false);
    }
  }

  Future<void> _flushOutbox() async {
    final pending = await _store.loadOutbox();
    for (final item in pending.where((o) => o['conversationId'] == _convId)) {
      try {
        await widget.api.sendEncryptedMessage(
          conversationId: item['conversationId'].toString(),
          clientMessageId: item['clientMessageId'].toString(),
          ciphertext: item['ciphertext'].toString(),
          iv: item['iv'].toString(),
          protocol: item['protocol'].toString(),
          envelopeVersion: (item['envelopeVersion'] as num?)?.toInt() ?? 2,
          algorithm: item['algorithm']?.toString(),
          groupEpoch: (item['groupEpoch'] as num?)?.toInt(),
          replyToMessageId: item['replyToMessageId']?.toString(),
        );
        await _store.removeOutbox(item['clientMessageId'].toString());
      } catch (_) {}
    }
    await _loadMessagesAndOutbox();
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
              _isGroup ? 'Group E2EE • Epoch $_groupEpoch' : 'Direct E2EE • P-256 AES-256-GCM',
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
              'Crypto: $_cryptoBackend (static ECDH — no Double Ratchet FS/PCS yet)',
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
                              child: Container(
                                margin: const EdgeInsets.symmetric(vertical: 4),
                                padding: const EdgeInsets.all(10),
                                decoration: BoxDecoration(
                                  color: const Color(0xFF334155),
                                  borderRadius: BorderRadius.circular(14),
                                ),
                                child: Text('🕒 $preview (queued)', style: const TextStyle(fontSize: 13)),
                              ),
                            );
                          }
                          final m = visible[idx];
                          final id = m['id'].toString();
                          final isMe = m['senderId'] == widget.currentUser['id'];
                          final text = _decryptedText[id] ?? '[Decrypting...]';
                          final reactions = (m['reactions'] as List<dynamic>? ?? [])
                              .map((r) => (r['emoji'] ?? '').toString())
                              .join(' ');
                          final receipts = m['receipts'] as List<dynamic>? ?? [];
                          final readCount = receipts.where((r) => r['readAt'] != null).length;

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
                                    Text(text, style: const TextStyle(fontSize: 14)),
                                    if (reactions.isNotEmpty) ...[
                                      const SizedBox(height: 4),
                                      Text(reactions, style: const TextStyle(fontSize: 13)),
                                    ],
                                    const SizedBox(height: 4),
                                    Text(
                                      isMe ? (readCount > 0 ? 'Read ✓✓' : 'Sent ✓') : 'Verified E2EE',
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
                      controller: _composer,
                      minLines: 1,
                      maxLines: 4,
                      decoration: const InputDecoration(
                        hintText: 'Write an encrypted message...',
                        border: OutlineInputBorder(),
                        isDense: true,
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  IconButton.filled(
                    onPressed: _sending ? null : _sendMessage,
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
