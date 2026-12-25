import { PrismaClient, AdminRole, AccountMode } from '@prisma/client';
import * as bcrypt from 'bcryptjs';
import * as crypto from 'crypto';
import { isProduction, isStrongAdminPassword } from '../src/common/config';

const prisma = new PrismaClient();

function hashEntry(prevHash: string | null, action: string, entityType: string, entityId: string) {
  return crypto
    .createHash('sha256')
    .update(`${prevHash ?? 'GENESIS'}|${action}|${entityType}|${entityId}|seed`)
    .digest('hex');
}

async function main() {
  const prod = isProduction();
  console.log(`Seeding ZYRO Connect database (NODE_ENV=${process.env.NODE_ENV || 'development'})...`);

  // Seed Feature Flags
  const flags = [
    { key: 'e2ee_direct_messages', description: 'End-to-end encrypted 1:1 messaging (ECDH P-256 + AES-256-GCM)', enabled: true },
    { key: 'e2ee_group_sender_keys', description: 'Epoch-rotated sender-key group encryption (e2ee-sender-key-v1)', enabled: true },
    { key: 'zyro_ai_assistant', description: 'ZYRO AI assistant with explicit per-request privacy consent', enabled: true },
    { key: 'webrtc_calls', description: '1:1 and group WebRTC voice/video calling signaling', enabled: true },
    { key: 'student_mode', description: 'Optional Student workspace mode', enabled: true },
    { key: 'business_mode', description: 'Optional Business catalog and quick replies mode', enabled: true },
    { key: 'public_channels', description: 'Public broadcast channels (non-E2EE)', enabled: true },
    { key: 'local_scam_shield', description: 'Client-side privacy-preserving scam heuristics', enabled: true },
  ];
  for (const f of flags) {
    await prisma.featureFlag.upsert({
      where: { key: f.key },
      update: { description: f.description, enabled: f.enabled },
      create: f,
    });
  }

  let adminEmail = process.env.SEED_ADMIN_EMAIL?.trim().toLowerCase() || '';
  let adminPassword = process.env.SEED_ADMIN_PASSWORD || '';
  let shouldSeedAdmin = true;

  if (prod) {
    // Strictly refuse default or weak admin credentials in production
    if (process.env.ALLOW_ADMIN_BOOTSTRAP !== 'true') {
      console.log('Production mode: skipping default admin account seed (set ALLOW_ADMIN_BOOTSTRAP=true with strong SEED_ADMIN_EMAIL and SEED_ADMIN_PASSWORD to bootstrap).');
      shouldSeedAdmin = false;
    } else {
      if (!adminEmail || !adminEmail.includes('@') || adminEmail.endsWith('.local')) {
        throw new Error('Production admin bootstrap requires a valid non-.local SEED_ADMIN_EMAIL.');
      }
      if (!isStrongAdminPassword(adminPassword)) {
        throw new Error(
          'Production admin bootstrap requires SEED_ADMIN_PASSWORD with >=14 chars, upper/lower/digit/symbol, and no placeholder terms.',
        );
      }
    }
  } else {
    if (!adminEmail) adminEmail = 'admin@zyroconnect.local';
    if (!adminPassword) {
      adminPassword = `${crypto.randomBytes(12).toString('base64url')}!A9`;
      console.log(`[DEV ONLY] Generated ephemeral seed admin password: ${adminPassword}`);
    }
  }

  let adminId: string | null = null;
  if (shouldSeedAdmin) {
    const passwordHash = await bcrypt.hash(adminPassword, 12);
    const admin = await prisma.user.upsert({
      where: { username: 'zyro_admin' },
      update: {},
      create: {
        phoneE164: '+919000000001',
        countryCode: '+91',
        username: 'zyro_admin',
        email: adminEmail,
        passwordHash,
        displayName: 'ZYRO Master Admin',
        bio: 'System Administrator — no access to private E2EE keys or message plaintext.',
        role: AdminRole.SUPER_ADMIN,
        accountMode: AccountMode.PERSONAL,
        mfaEnabled: false,
        privacySettings: {
          create: {
            phoneNumberVisibility: 'NOBODY',
            showNotificationPreview: false,
            aiDataSharingConsent: false,
          },
        },
      },
    });
    adminId = admin.id;
    console.log(`Admin account ready: ${adminEmail} (MFA enrollment required on first Admin Portal login)`);
  }

  // Seed Official Public Broadcast Channel if an owner exists
  const ownerUser =
    adminId
      ? { id: adminId }
      : await prisma.user.findFirst({ where: { role: AdminRole.SUPER_ADMIN }, select: { id: true } });

  if (ownerUser) {
    const channel = await prisma.channel.upsert({
      where: { handle: 'zyro_official' },
      update: {},
      create: {
        handle: 'zyro_official',
        name: 'ZYRO Connect Official',
        description: 'Official announcements, security advisories, and feature updates from the ZYRO Connect team.',
        category: 'TECH',
        isPublic: true,
        isVerified: true,
        ownerId: ownerUser.id,
      },
    });

    const existingPosts = await prisma.channelPost.count({ where: { channelId: channel.id } });
    if (existingPosts === 0) {
      await prisma.channelPost.createMany({
        data: [
          {
            channelId: channel.id,
            content:
              'Welcome to ZYRO Connect v0.2 — Connect Beyond Boundaries. Private 1:1 conversations use ECDH P-256 + AES-256-GCM; groups use epoch-rotated sender-key envelopes (e2ee-sender-key-v1). Public channels like this one are unencrypted broadcast feeds.',
            isPinned: true,
            viewCount: 1,
          },
          {
            channelId: channel.id,
            content:
              'Privacy Reminder: ZYRO AI never reads your private messages automatically. Only text you explicitly select and approve is processed.',
            isPinned: false,
            viewCount: 1,
          },
        ],
      });
    }
  }

  const auditCount = await prisma.auditLog.count();
  if (auditCount === 0 && ownerUser) {
    const entryHash = hashEntry(null, 'SYSTEM_SEED', 'System', 'zyro-connect');
    await prisma.auditLog.create({
      data: {
        actorId: ownerUser.id,
        action: 'SYSTEM_SEED',
        entityType: 'System',
        entityId: 'zyro-connect',
        metadata: { environment: process.env.NODE_ENV || 'development' },
        prevHash: null,
        entryHash,
      },
    });
  }

  console.log('Seed complete.');
}

main()
  .catch((e) => {
    console.error('Seed error:', e?.message || e);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
