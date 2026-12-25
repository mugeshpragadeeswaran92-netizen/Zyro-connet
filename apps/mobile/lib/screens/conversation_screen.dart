import 'package:flutter/material.dart';
import '../services/api_client.dart';

/// Functional Conversation View for ZYRO Connect V2.1 (Private & Group Chats).
/// Displays real server message history, protocol metadata, reactions, epoch info,
/// and strict honest disclosure about native Double Ratchet / Keychain E2EE parity.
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
  List<dynamic> _messages = [];
  bool _loading = true;
  String? _error;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final msgs = await widget.api.getMessages(widget.conversation['id'].toString());
      if (mounted) setState(() => _messages = msgs);
    } catch (e) {
      if (mounted) setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final isGroup = widget.conversation['type'] == 'GROUP' ||
        widget.conversation['type'] == 'COMMUNITY_ANNOUNCEMENT';
    final title = (widget.conversation['title'] ?? 'Direct Encrypted Chat').toString();
    final epoch = widget.conversation['groupEpoch'] ?? 1;

    return Scaffold(
      appBar: AppBar(
        title: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(title, style: const TextStyle(fontSize: 16)),
            Text(
              isGroup ? 'Group E2EE • Epoch $epoch' : 'Direct Encrypted • V2 Envelope',
              style: const TextStyle(fontSize: 11, color: Color(0xFF00D4FF)),
            ),
          ],
        ),
        actions: [
          IconButton(icon: const Icon(Icons.refresh), onPressed: _load),
        ],
      ),
      body: Column(
        children: [
          Container(
            width: double.infinity,
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
            color: const Color(0xFF0F1F3D),
            child: const Text(
              'Security policy: Backend rejects plaintextContent in private chats. Native mobile Double Ratchet / ciphertext decryption requires native crypto plugin integration (see docs/CRYPTO_PROTOCOL_EVALUATION.md).',
              style: TextStyle(fontSize: 11, color: Color(0xFFBFE8FF)),
            ),
          ),
          Expanded(
            child: _loading
                ? const Center(child: CircularProgressIndicator())
                : _error != null
                    ? Center(child: Padding(padding: const EdgeInsets.all(16), child: Text(_error!)))
                    : _messages.isEmpty
                        ? const Center(child: Text('No encrypted messages in this conversation yet.'))
                        : ListView.builder(
                            padding: const EdgeInsets.all(12),
                            itemCount: _messages.length,
                            itemBuilder: (_, idx) {
                              final m = _messages[idx] as Map<String, dynamic>;
                              final isMe = m['senderId'] == widget.currentUser['id'];
                              final proto = (m['protocol'] ?? 'unknown').toString();
                              final deleted = m['deletedForEveryone'] == true;
                              return Align(
                                alignment: isMe ? Alignment.centerRight : Alignment.centerLeft,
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
                                      Text(
                                        deleted
                                            ? 'Message deleted'
                                            : (m['isEncrypted'] == true
                                                ? '🔒 Encrypted envelope ($proto)'
                                                : (m['plaintextContent'] ?? '').toString()),
                                        style: const TextStyle(fontSize: 13),
                                      ),
                                      const SizedBox(height: 4),
                                      Text(
                                        'v${m['envelopeVersion'] ?? 2} • ${m['type'] ?? 'TEXT'}',
                                        style: const TextStyle(fontSize: 10, color: Colors.white70),
                                      ),
                                    ],
                                  ),
                                ),
                              );
                            },
                          ),
          ),
        ],
      ),
    );
  }
}
