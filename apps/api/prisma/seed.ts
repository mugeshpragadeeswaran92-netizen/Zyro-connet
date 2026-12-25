import { PrismaClient, AdminRole, AccountMode } from '@prisma/client';
import * as bcrypt from 'bcryptjs';
import * as crypto from 'crypto';

const prisma = new PrismaClient();

function hashEntry(prevHash: string | null, action: string, entityType: string, entityId: string) {
  return crypto
    .createHash('sha256')
    .update(`${prevHash ?? 'GENESIS'}|${action}|${entityType}|${entityId}|seed`)
    .digest('hex');
}

async function main() {
  console.log('Seeding ZYRO Connect development database...');

  // Seed Feature Flags
  const flags = [
    { key: 'e2ee_direct_messages', description: 'End-to-end encrypted 1:1 messaging (ECDH P-256 + AES-256-GCM)', enabled: true },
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

  // Seed Admin Account (Development Only)
  const adminEmail = process.env.SEED_ADMIN_EMAIL || 'admin@zyroconnect.local';
  const adminPassword = process.env.SEED_ADMIN_PASSWORD || 'ZyroAdmin!Dev2026ChangeMe';
  const passwordHash = await bcrypt.hash(adminPassword, 10);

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
      privacySettings: {
        create: {
          phoneNumberVisibility: 'NOBODY',
          showNotificationPreview: false,
          aiDataSharingConsent: false,
        },
      },
    },
  });

  // Seed Official Public Broadcast Channel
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
      ownerId: admin.id,
    },
  });

  const existingPosts = await prisma.channelPost.count({ where: { channelId: channel.id } });
  if (existingPosts === 0) {
    await prisma.channelPost.createMany({
      data: [
        {
          channelId: channel.id,
          content:
            'Welcome to ZYRO Connect — Connect Beyond Boundaries. Private 1:1 conversations use client-side end-to-end encryption (ECDH P-256 + AES-256-GCM). Public channels like this one are unencrypted broadcast feeds.',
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

  // Seed initial audit log entry if empty
  const auditCount = await prisma.auditLog.count();
  if (auditCount === 0) {
    const entryHash = hashEntry(null, 'SYSTEM_SEED', 'System', 'zyro-connect');
    await prisma.auditLog.create({
      data: {
        actorId: admin.id,
        action: 'SYSTEM_SEED',
        entityType: 'System',
        entityId: 'zyro-connect',
        metadata: { environment: process.env.NODE_ENV || 'development' },
        prevHash: null,
        entryHash,
      },
    });
  }

  console.log(`Seed complete. Admin login: ${adminEmail} / username: zyro_admin`);
}

main()
  .catch((e) => {
    console.error('Seed error:', e);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
