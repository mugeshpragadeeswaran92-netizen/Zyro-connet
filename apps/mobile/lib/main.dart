import 'package:flutter/material.dart';
import 'services/api_client.dart';
import 'services/native_crypto.dart';
import 'services/secure_store.dart';
import 'screens/conversation_screen.dart';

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

class ZyroConnectApp extends StatefulWidget {
  const ZyroConnectApp({super.key});

  @override
  State<ZyroConnectApp> createState() => _ZyroConnectAppState();
}

class _ZyroConnectAppState extends State<ZyroConnectApp> {
  ThemeMode _themeMode = ThemeMode.dark;

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'ZYRO Connect V2',
      debugShowCheckedModeBanner: false,
      themeMode: _themeMode,
      theme: ThemeData(
        brightness: Brightness.light,
        colorScheme: ColorScheme.fromSeed(seedColor: ZyroColors.electricBlue),
        useMaterial3: true,
      ),
      darkTheme: ThemeData(
        brightness: Brightness.dark,
        scaffoldBackgroundColor: ZyroColors.deepNavy,
        colorScheme: const ColorScheme.dark(
          primary: ZyroColors.electricBlue,
          secondary: ZyroColors.cyanGlow,
          surface: ZyroColors.surfaceNavy,
        ),
        useMaterial3: true,
      ),
      home: ZyroAuthGate(
        onToggleTheme: () => setState(() {
          _themeMode = _themeMode == ThemeMode.dark ? ThemeMode.light : ThemeMode.dark;
        }),
      ),
    );
  }
}

class ZyroAuthGate extends StatefulWidget {
  final VoidCallback onToggleTheme;
  const ZyroAuthGate({super.key, required this.onToggleTheme});

  @override
  State<ZyroAuthGate> createState() => _ZyroAuthGateState();
}

class _ZyroAuthGateState extends State<ZyroAuthGate> {
  final ZyroApiClient _api = ZyroApiClient();
  Map<String, dynamic>? _user;
  final _phoneCtrl = TextEditingController();
  final _otpCtrl = TextEditingController();
  final _emailCtrl = TextEditingController();
  final _passwordCtrl = TextEditingController();
  final _usernameCtrl = TextEditingController();
  final _nameCtrl = TextEditingController();
  String _mode = 'otp'; // otp | email_login | email_register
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

  Future<void> _registerNativeDeviceKey() async {
    final deviceId = _api.deviceId;
    if (deviceId == null || deviceId.isEmpty) return;
    try {
      final crypto = ZyroNativeCrypto(ZyroSecureKeyStore());
      final bundle = await crypto.getOrCreateIdentityKey();
      final proof = await crypto.signKeyRotationProof(deviceId, bundle.fingerprint);
      await _api.updateDeviceKey(
        identityKeyPub: bundle.publicJwkString,
        signingKeyPub: bundle.signingPublicJwkString,
        registrationProof: proof,
      );
    } catch (_) {
      // Non-native test hosts without platform channel will skip key upload cleanly.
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
      await _registerNativeDeviceKey();
      setState(() => _user = res['user'] as Map<String, dynamic>);
    } catch (e) {
      setState(() => _error = e.toString());
    } finally {
      setState(() => _loading = false);
    }
  }

  Future<void> _submitEmailAuth() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final res = _mode == 'email_register'
          ? await _api.registerEmail(
              email: _emailCtrl.text.trim(),
              password: _passwordCtrl.text,
              username: _usernameCtrl.text.trim(),
              displayName: _nameCtrl.text.trim(),
            )
          : await _api.loginEmail(
              email: _emailCtrl.text.trim(),
              password: _passwordCtrl.text,
            );
      if (res['mfaRequired'] == true || res['mfaSetupRequired'] == true) {
        setState(() => _error = 'Admin MFA required: please sign in via the Admin Portal.');
        return;
      }
      await _registerNativeDeviceKey();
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
      return ZyroHomeShell(
        api: _api,
        user: _user!,
        onToggleTheme: widget.onToggleTheme,
        onSignOut: () async {
          await _api.logout();
          if (mounted) setState(() => _user = null);
        },
      );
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
                  child: Image.asset('assets/images/zyro_logo.png', width: 96, height: 96),
                ),
                const SizedBox(height: 14),
                const Text('ZYRO Connect V2', style: TextStyle(fontSize: 24, fontWeight: FontWeight.bold)),
                const SizedBox(height: 4),
                const Text('Connect Beyond Boundaries.', style: TextStyle(color: ZyroColors.cyanGlow)),
                const SizedBox(height: 20),
                SegmentedButton<String>(
                  segments: const [
                    ButtonSegment(value: 'otp', label: Text('OTP')),
                    ButtonSegment(value: 'email_login', label: Text('Login')),
                    ButtonSegment(value: 'email_register', label: Text('Register')),
                  ],
                  selected: {_mode},
                  onSelectionChanged: (s) => setState(() {
                    _mode = s.first;
                    _error = null;
                  }),
                ),
                const SizedBox(height: 18),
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
                if (_mode == 'otp') ...[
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
                      decoration: const InputDecoration(labelText: 'Mobile Number (+91)', border: OutlineInputBorder()),
                    ),
                    const SizedBox(height: 14),
                    SizedBox(
                      width: double.infinity,
                      child: FilledButton(
                        onPressed: _loading ? null : _sendOtp,
                        child: Text(_loading ? 'Sending...' : 'Send OTP Code'),
                      ),
                    ),
                  ] else ...[
                    TextField(controller: _otpCtrl, decoration: const InputDecoration(labelText: '6-digit OTP', border: OutlineInputBorder())),
                    const SizedBox(height: 10),
                    TextField(controller: _usernameCtrl, decoration: const InputDecoration(labelText: 'Username (new users)', border: OutlineInputBorder())),
                    const SizedBox(height: 10),
                    TextField(controller: _nameCtrl, decoration: const InputDecoration(labelText: 'Display Name (new users)', border: OutlineInputBorder())),
                    const SizedBox(height: 14),
                    SizedBox(
                      width: double.infinity,
                      child: FilledButton(
                        onPressed: _loading ? null : _verifyOtp,
                        child: Text(_loading ? 'Verifying...' : 'Verify & Continue'),
                      ),
                    ),
                  ],
                ] else ...[
                  TextField(controller: _emailCtrl, keyboardType: TextInputType.emailAddress, decoration: const InputDecoration(labelText: 'Email', border: OutlineInputBorder())),
                  const SizedBox(height: 10),
                  TextField(controller: _passwordCtrl, obscureText: true, decoration: const InputDecoration(labelText: 'Password', border: OutlineInputBorder())),
                  if (_mode == 'email_register') ...[
                    const SizedBox(height: 10),
                    TextField(controller: _usernameCtrl, decoration: const InputDecoration(labelText: 'Username', border: OutlineInputBorder())),
                    const SizedBox(height: 10),
                    TextField(controller: _nameCtrl, decoration: const InputDecoration(labelText: 'Display Name', border: OutlineInputBorder())),
                  ],
                  const SizedBox(height: 14),
                  SizedBox(
                    width: double.infinity,
                    child: FilledButton(
                      onPressed: _loading ? null : _submitEmailAuth,
                      child: Text(_loading ? 'Please wait...' : (_mode == 'email_register' ? 'Create Account' : 'Sign In')),
                    ),
                  ),
                ],
                const SizedBox(height: 16),
                const Text(
                  'Honest Notice: Native Android Keystore / iOS Keychain E2EE key engine and WebRTC media are scheduled for integration; this build connects to the V2 backend API.',
                  textAlign: TextAlign.center,
                  style: TextStyle(fontSize: 10, color: Colors.grey),
                ),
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
  final VoidCallback onToggleTheme;
  final Future<void> Function() onSignOut;

  const ZyroHomeShell({
    super.key,
    required this.api,
    required this.user,
    required this.onToggleTheme,
    required this.onSignOut,
  });

  @override
  State<ZyroHomeShell> createState() => _ZyroHomeShellState();
}

class _ZyroHomeShellState extends State<ZyroHomeShell> {
  int _index = 0;
  List<dynamic> _conversations = [];
  List<dynamic> _calls = [];
  List<dynamic> _statuses = [];
  List<dynamic> _channels = [];
  List<dynamic> _communities = [];
  List<dynamic> _devices = [];
  List<dynamic> _notifications = [];
  final _aiPromptCtrl = TextEditingController();
  final _statusCtrl = TextEditingController();
  final _searchCtrl = TextEditingController();
  List<dynamic> _searchResults = [];
  bool _aiConsent = false;
  String _aiResponse = '';
  bool _loading = false;

  @override
  void initState() {
    super.initState();
    _refresh();
  }

  Future<void> _refresh() async {
    setState(() => _loading = true);
    try {
      final results = await Future.wait([
        widget.api.listConversations(),
        widget.api.getCallHistory(),
        widget.api.listStatuses(),
        widget.api.listChannels(),
        widget.api.listCommunities(),
        widget.api.listDevices(),
        widget.api.getNotifications(),
      ]);
      if (!mounted) return;
      setState(() {
        _conversations = results[0];
        _calls = results[1];
        _statuses = results[2];
        _channels = results[3];
        _communities = results[4];
        _devices = results[5];
        _notifications = results[6];
      });
    } catch (_) {} finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final pages = [
      // 0: Chats + Contact Discovery
      ListView(
        padding: const EdgeInsets.all(14),
        children: [
          TextField(
            controller: _searchCtrl,
            decoration: InputDecoration(
              labelText: 'Discover users by @username',
              border: const OutlineInputBorder(),
              suffixIcon: IconButton(
                icon: const Icon(Icons.search),
                onPressed: () async {
                  if (_searchCtrl.text.trim().length < 2) return;
                  final found = await widget.api.searchUsers(_searchCtrl.text.trim());
                  setState(() => _searchResults = found);
                },
              ),
            ),
          ),
          if (_searchResults.isNotEmpty) ...[
            const SizedBox(height: 8),
            ..._searchResults.map((u) => Card(
                  child: ListTile(
                    leading: const Icon(Icons.person_outline, color: ZyroColors.cyanGlow),
                    title: Text(u['displayName'].toString()),
                    subtitle: Text('@${u['username']}'),
                  ),
                )),
          ],
          const SizedBox(height: 12),
          if (_conversations.isEmpty)
            const Padding(
              padding: EdgeInsets.all(24),
              child: Text('No conversations yet. Search by @username to connect.', textAlign: TextAlign.center),
            )
          else
            ..._conversations.map((c) => Card(
                  color: ZyroColors.surfaceNavy,
                  child: ListTile(
                    leading: const CircleAvatar(
                      backgroundColor: ZyroColors.electricBlue,
                      child: Icon(Icons.lock, size: 18, color: ZyroColors.deepNavy),
                    ),
                    title: Text((c['title'] ?? 'Direct Encrypted Chat').toString()),
                    subtitle: Text('${c['type']} • Epoch ${c['groupEpoch'] ?? 1}'),
                    trailing: Text('${c['unreadCount'] ?? 0}'),
                    onTap: () => Navigator.of(context).push(
                      MaterialPageRoute(
                        builder: (_) => ConversationScreen(
                          api: widget.api,
                          conversation: c as Map<String, dynamic>,
                          currentUser: widget.user,
                        ),
                      ),
                    ),
                  ),
                )),
        ],
      ),
      // 1: Calls
      ListView(
        padding: const EdgeInsets.all(14),
        children: _calls.isEmpty
            ? [const Center(child: Padding(padding: EdgeInsets.all(24), child: Text('No WebRTC call history yet.')))]
            : _calls
                .map((call) => Card(
                      color: ZyroColors.surfaceNavy,
                      child: ListTile(
                        leading: Icon(call['type'] == 'VIDEO' ? Icons.videocam : Icons.call, color: ZyroColors.cyanGlow),
                        title: Text('${call['type']} • ${call['status']}'),
                        subtitle: Text('Duration: ${call['durationSeconds'] ?? 0}s'),
                      ),
                    ))
                .toList(),
      ),
      // 2: Status Updates
      ListView(
        padding: const EdgeInsets.all(14),
        children: [
          Row(
            children: [
              Expanded(
                child: TextField(
                  controller: _statusCtrl,
                  decoration: const InputDecoration(hintText: 'Post a 24h status update...', border: OutlineInputBorder()),
                ),
              ),
              const SizedBox(width: 8),
              FilledButton(
                onPressed: () async {
                  final text = _statusCtrl.text.trim();
                  if (text.isEmpty) return;
                  await widget.api.createStatus(text);
                  _statusCtrl.clear();
                  _refresh();
                },
                child: const Text('Post'),
              ),
            ],
          ),
          const SizedBox(height: 12),
          ..._statuses.map((s) => Card(
                color: ZyroColors.surfaceNavy,
                child: ListTile(
                  title: Text(s['content'].toString()),
                  subtitle: Text('@${s['user']?['username'] ?? ''} • ${s['visibility']}'),
                ),
              )),
        ],
      ),
      // 3: Communities & Channels
      ListView(
        padding: const EdgeInsets.all(14),
        children: [
          const Text('Communities', style: TextStyle(fontWeight: FontWeight.bold, fontSize: 15)),
          const SizedBox(height: 6),
          if (_communities.isEmpty) const Text('No communities yet.', style: TextStyle(fontSize: 12)),
          ..._communities.map((cm) => Card(
                color: ZyroColors.surfaceNavy,
                child: ListTile(
                  leading: const Icon(Icons.groups, color: ZyroColors.electricBlue),
                  title: Text(cm['name'].toString()),
                  subtitle: Text(cm['category'].toString()),
                ),
              )),
          const SizedBox(height: 14),
          const Text('Public Broadcast Channels (Non-E2EE)', style: TextStyle(fontWeight: FontWeight.bold, fontSize: 15)),
          const SizedBox(height: 6),
          ..._channels.map((ch) => Card(
                color: ZyroColors.surfaceNavy,
                child: ListTile(
                  leading: const Icon(Icons.campaign, color: ZyroColors.cyanGlow),
                  title: Text(ch['name'].toString()),
                  subtitle: Text('@${ch['handle']} • Non-E2EE public feed'),
                ),
              )),
        ],
      ),
      // 4: ZYRO AI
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
            if (_aiResponse.isNotEmpty) Expanded(child: SingleChildScrollView(child: Text(_aiResponse))),
          ],
        ),
      ),
      // 5: Settings, Security, Notifications & Linked Devices
      ListView(
        padding: const EdgeInsets.all(14),
        children: [
          ListTile(
            leading: const Icon(Icons.brightness_6),
            title: const Text('Toggle Light / Dark Theme'),
            onTap: widget.onToggleTheme,
          ),
          FutureBuilder<String>(
            future: ZyroSecureKeyStore().platformInfo(),
            builder: (_, snap) => ListTile(
              dense: true,
              leading: const Icon(Icons.security, color: ZyroColors.cyanGlow),
              title: const Text('Secure Key Storage'),
              subtitle: Text(snap.data ?? 'Checking native keystore...'),
            ),
          ),
          const Divider(),
          Text('Notifications (${_notifications.length})', style: const TextStyle(fontWeight: FontWeight.bold)),
          ..._notifications.take(5).map((n) => ListTile(
                dense: true,
                title: Text(n['title'].toString()),
                subtitle: Text(n['body'].toString()),
              )),
          const Divider(),
          Text('Linked Devices (${_devices.length})', style: const TextStyle(fontWeight: FontWeight.bold)),
          ..._devices.map((d) => ListTile(
                dense: true,
                leading: Icon(d['isRevoked'] == true ? Icons.block : Icons.devices),
                title: Text(d['deviceName'].toString()),
                subtitle: Text('${d['deviceType']} • ${d['isRevoked'] == true ? "Revoked" : "Active"}'),
                trailing: d['isRevoked'] == true
                    ? null
                    : TextButton(
                        onPressed: () async {
                          await widget.api.revokeDevice(d['id'].toString());
                          _refresh();
                        },
                        child: const Text('Revoke'),
                      ),
              )),
        ],
      ),
    ];

    return Scaffold(
      appBar: AppBar(
        backgroundColor: ZyroColors.surfaceNavy,
        title: Text('ZYRO • @${widget.user['username']}'),
        actions: [
          if (_loading) const Padding(padding: EdgeInsets.all(14), child: SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))),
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
          NavigationDestination(icon: Icon(Icons.circle_outlined), label: 'Status'),
          NavigationDestination(icon: Icon(Icons.groups_outlined), label: 'Social'),
          NavigationDestination(icon: Icon(Icons.auto_awesome_outlined), label: 'AI'),
          NavigationDestination(icon: Icon(Icons.settings_outlined), label: 'Settings'),
        ],
      ),
    );
  }
}
