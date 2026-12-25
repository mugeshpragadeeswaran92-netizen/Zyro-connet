import 'package:flutter/material.dart';
import 'services/api_client.dart';

void main() {
  runApp(const ZyroConnectApp());
}

class ZyroColors {
  static const electricBlue = Color(0xFF00A3FF);
  static const cyanGlow = Color(0xFF00D4FF);
  static const deepNavy = Color(0xFF040B1A);
  static const surfaceNavy = Color(0xFF081226);
  static const elevatedNavy = Color(0xFF0F1F3D);
  static const borderNavy = Color(0xFF183058);
}

class ZyroConnectApp extends StatelessWidget {
  const ZyroConnectApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'ZYRO Connect',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        brightness: Brightness.dark,
        scaffoldBackgroundColor: ZyroColors.deepNavy,
        colorScheme: const ColorScheme.dark(
          primary: ZyroColors.electricBlue,
          secondary: ZyroColors.cyanGlow,
          surface: ZyroColors.surfaceNavy,
        ),
        useMaterial3: true,
      ),
      home: const ZyroAuthGate(),
    );
  }
}

class ZyroAuthGate extends StatefulWidget {
  const ZyroAuthGate({super.key});

  @override
  State<ZyroAuthGate> createState() => _ZyroAuthGateState();
}

class _ZyroAuthGateState extends State<ZyroAuthGate> {
  final ZyroApiClient _api = ZyroApiClient();
  Map<String, dynamic>? _user;
  final _phoneCtrl = TextEditingController();
  final _otpCtrl = TextEditingController();
  final _usernameCtrl = TextEditingController();
  final _nameCtrl = TextEditingController();
  String? _devOtp;
  String? _error;
  bool _awaitingOtp = false;
  bool _loading = false;

  Future<void> _sendOtp() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final res = await _api.requestOtp('+91', _phoneCtrl.text.trim());
      setState(() {
        _awaitingOtp = true;
        _devOtp = res['devOtpCode']?.toString();
      });
    } catch (e) {
      setState(() => _error = e.toString());
    } finally {
      setState(() => _loading = false);
    }
  }

  Future<void> _verifyOtp() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final res = await _api.verifyOtp(
        countryCode: '+91',
        phone: _phoneCtrl.text.trim(),
        otp: _otpCtrl.text.trim(),
        username: _usernameCtrl.text.trim(),
        displayName: _nameCtrl.text.trim(),
      );
      setState(() => _user = res['user'] as Map<String, dynamic>);
    } catch (e) {
      setState(() => _error = e.toString());
    } finally {
      setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    if (_user != null) {
      return ZyroHomeShell(api: _api, user: _user!, onSignOut: () => setState(() => _user = null));
    }

    return Scaffold(
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                ClipRRect(
                  borderRadius: BorderRadius.circular(24),
                  child: Image.asset('assets/images/zyro_logo.png', width: 112, height: 112),
                ),
                const SizedBox(height: 16),
                const Text('ZYRO Connect', style: TextStyle(fontSize: 26, fontWeight: FontWeight.bold)),
                const SizedBox(height: 4),
                const Text('Connect Beyond Boundaries.', style: TextStyle(color: ZyroColors.cyanGlow)),
                const SizedBox(height: 28),
                if (_error != null)
                  Container(
                    padding: const EdgeInsets.all(12),
                    margin: const EdgeInsets.only(bottom: 12),
                    decoration: BoxDecoration(
                      color: Colors.red.withValues(alpha: 0.15),
                      borderRadius: BorderRadius.circular(12),
                    ),
                    child: Text(_error!, style: const TextStyle(fontSize: 12, color: Colors.redAccent)),
                  ),
                if (_devOtp != null)
                  Container(
                    padding: const EdgeInsets.all(12),
                    margin: const EdgeInsets.only(bottom: 12),
                    decoration: BoxDecoration(
                      color: ZyroColors.electricBlue.withValues(alpha: 0.15),
                      borderRadius: BorderRadius.circular(12),
                    ),
                    child: Text('DEV MODE TEST OTP: $_devOtp', style: const TextStyle(fontFamily: 'monospace')),
                  ),
                if (!_awaitingOtp) ...[
                  TextField(
                    controller: _phoneCtrl,
                    keyboardType: TextInputType.phone,
                    decoration: const InputDecoration(
                      labelText: 'Mobile Number (+91)',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 16),
                  SizedBox(
                    width: double.infinity,
                    child: FilledButton(
                      onPressed: _loading ? null : _sendOtp,
                      child: Text(_loading ? 'Sending...' : 'Send OTP Code'),
                    ),
                  ),
                ] else ...[
                  TextField(controller: _otpCtrl, decoration: const InputDecoration(labelText: '6-digit OTP', border: OutlineInputBorder())),
                  const SizedBox(height: 12),
                  TextField(controller: _usernameCtrl, decoration: const InputDecoration(labelText: 'Username (new users)', border: OutlineInputBorder())),
                  const SizedBox(height: 12),
                  TextField(controller: _nameCtrl, decoration: const InputDecoration(labelText: 'Display Name (new users)', border: OutlineInputBorder())),
                  const SizedBox(height: 16),
                  SizedBox(
                    width: double.infinity,
                    child: FilledButton(
                      onPressed: _loading ? null : _verifyOtp,
                      child: Text(_loading ? 'Verifying...' : 'Verify & Continue'),
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class ZyroHomeShell extends StatefulWidget {
  final ZyroApiClient api;
  final Map<String, dynamic> user;
  final VoidCallback onSignOut;

  const ZyroHomeShell({super.key, required this.api, required this.user, required this.onSignOut});

  @override
  State<ZyroHomeShell> createState() => _ZyroHomeShellState();
}

class _ZyroHomeShellState extends State<ZyroHomeShell> {
  int _index = 0;
  List<dynamic> _conversations = [];
  List<dynamic> _statuses = [];
  List<dynamic> _channels = [];
  final _aiPromptCtrl = TextEditingController();
  bool _aiConsent = false;
  String _aiResponse = '';

  @override
  void initState() {
    super.initState();
    _refresh();
  }

  Future<void> _refresh() async {
    try {
      final results = await Future.wait([
        widget.api.listConversations(),
        widget.api.listStatuses(),
        widget.api.listChannels(),
      ]);
      if (mounted) {
        setState(() {
          _conversations = results[0];
          _statuses = results[1];
          _channels = results[2];
        });
      }
    } catch (_) {}
  }

  @override
  Widget build(BuildContext context) {
    final pages = [
      // Chats
      ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_conversations.isEmpty)
            const Padding(
              padding: EdgeInsets.all(24),
              child: Text('No conversations yet. Connect with users via @username.', textAlign: TextAlign.center),
            )
          else
            ..._conversations.map((c) => Card(
                  color: ZyroColors.surfaceNavy,
                  child: ListTile(
                    leading: const CircleAvatar(backgroundColor: ZyroColors.electricBlue, child: Icon(Icons.lock, size: 18, color: ZyroColors.deepNavy)),
                    title: Text((c['title'] ?? 'Direct Encrypted Chat').toString()),
                    subtitle: Text((c['type'] ?? 'DIRECT').toString()),
                  ),
                )),
        ],
      ),
      // Calls
      const Center(child: Text('WebRTC Call History synced from ZYRO API.')),
      // Updates
      ListView(
        padding: const EdgeInsets.all(16),
        children: _statuses.isEmpty
            ? [const Center(child: Padding(padding: EdgeInsets.all(24), child: Text('No active 24h status updates.')))]
            : _statuses
                .map((s) => Card(
                      color: ZyroColors.surfaceNavy,
                      child: ListTile(title: Text(s['content'].toString()), subtitle: Text('@${s['user']?['username'] ?? ''}')),
                    ))
                .toList(),
      ),
      // Communities & Channels
      ListView(
        padding: const EdgeInsets.all(16),
        children: _channels
            .map((ch) => Card(
                  color: ZyroColors.surfaceNavy,
                  child: ListTile(
                    leading: const Icon(Icons.campaign, color: ZyroColors.cyanGlow),
                    title: Text(ch['name'].toString()),
                    subtitle: const Text('Public broadcast channel (Non-E2EE)'),
                  ),
                ))
            .toList(),
      ),
      // ZYRO AI
      Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            const Text('ZYRO AI Assistant (Consent Required)', style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
            const SizedBox(height: 12),
            TextField(
              controller: _aiPromptCtrl,
              maxLines: 3,
              decoration: const InputDecoration(hintText: 'Enter selected text only...', border: OutlineInputBorder()),
            ),
            CheckboxListTile(
              value: _aiConsent,
              onChanged: (v) => setState(() => _aiConsent = v ?? false),
              title: const Text('I explicitly consent to processing this text with ZYRO AI.', style: TextStyle(fontSize: 12)),
            ),
            FilledButton(
              onPressed: () async {
                if (!_aiConsent) return;
                final res = await widget.api.runAiAssist(prompt: _aiPromptCtrl.text, explicitConsent: true);
                setState(() => _aiResponse = res['response']?.toString() ?? '');
              },
              child: const Text('Run ZYRO AI'),
            ),
            const SizedBox(height: 16),
            if (_aiResponse.isNotEmpty) Text(_aiResponse),
          ],
        ),
      ),
    ];

    return Scaffold(
      appBar: AppBar(
        backgroundColor: ZyroColors.surfaceNavy,
        title: Text('ZYRO Connect • @${widget.user['username']}'),
        actions: [
          IconButton(onPressed: _refresh, icon: const Icon(Icons.refresh)),
          IconButton(onPressed: widget.onSignOut, icon: const Icon(Icons.logout)),
        ],
      ),
      body: pages[_index],
      bottomNavigationBar: NavigationBar(
        backgroundColor: ZyroColors.surfaceNavy,
        selectedIndex: _index,
        onDestinationSelected: (i) => setState(() => _index = i),
        destinations: const [
          NavigationDestination(icon: Icon(Icons.chat_bubble_outline), label: 'Chats'),
          NavigationDestination(icon: Icon(Icons.call_outlined), label: 'Calls'),
          NavigationDestination(icon: Icon(Icons.circle_outlined), label: 'Updates'),
          NavigationDestination(icon: Icon(Icons.groups_outlined), label: 'Communities'),
          NavigationDestination(icon: Icon(Icons.auto_awesome_outlined), label: 'ZYRO AI'),
        ],
      ),
    );
  }
}
