import {
  BadRequestException,
  Body,
  Controller,
  Delete,
  ForbiddenException,
  Get,
  NotFoundException,
  Param,
  Patch,
  Post,
  Query,
  Res,
  UploadedFile,
  UseGuards,
  UseInterceptors,
} from '@nestjs/common';
import { ApiBearerAuth, ApiTags } from '@nestjs/swagger';
import { FileInterceptor } from '@nestjs/platform-express';
import { Response } from 'express';
import * as fs from 'fs';
import * as path from 'path';
import * as crypto from 'crypto';
import { PrismaService } from '../common/prisma.service';
import { RedisService } from '../common/redis.service';
import { AuthUserPayload, CurrentUser, JwtAuthGuard } from '../common/auth.guards';
import { getJwtAccessSecret } from '../common/config';
import { analyzeMessageForScam, detectLanguageHeuristic } from '@zyro/shared';

const ALLOWED_MEDIA_MIME_PREFIXES = ['image/', 'video/', 'audio/', 'application/pdf', 'text/plain', 'application/octet-stream'];
const BLOCKED_EXTENSIONS = new Set(['.exe', '.dll', '.bat', '.cmd', '.sh', '.ps1', '.msi', '.js', '.mjs', '.vbs', '.scr', '.hta', '.svg', '.html', '.htm']);
const MAX_UPLOAD_BYTES = 25 * 1024 * 1024; // 25 MB

function hasDangerousMagicBytes(buf: Buffer): boolean {
  if (buf.length < 4) return false;
  // Reject Windows PE (MZ), Linux ELF, shell shebang (#!), Java class / Mach-O
  if (buf[0] === 0x4d && buf[1] === 0x5a) return true; // MZ
  if (buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) return true; // ELF
  if (buf[0] === 0x23 && buf[1] === 0x21) return true; // #!
  const head = buf.subarray(0, Math.min(buf.length, 64)).toString('utf8').trimStart().toLowerCase();
  if (head.startsWith('<script') || head.startsWith('<!doctype html') || head.startsWith('<html') || head.startsWith('<svg')) {
    return true;
  }
  return false;
}

function signMediaToken(mediaId: string, userId: string, deviceId: string, expiresAtMs: number): string {
  return crypto
    .createHmac('sha256', getJwtAccessSecret())
    .update(`media:${mediaId}:${userId}:${deviceId}:${expiresAtMs}`)
    .digest('hex');
}

function verifyMediaToken(mediaId: string, userId: string, deviceId: string, expiresAtMs: number, sig: string): boolean {
  if (!sig || !Number.isFinite(expiresAtMs) || Date.now() > expiresAtMs) return false;
  const expected = signMediaToken(mediaId, userId, deviceId, expiresAtMs);
  if (expected.length !== sig.length) return false;
  return crypto.timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(sig, 'hex'));
}

function canonicalPubKey(jwkStr: string): string {
  const parsed = JSON.parse(jwkStr);
  return JSON.stringify({ crv: parsed.crv, kty: parsed.kty, x: parsed.x, y: parsed.y });
}

@ApiTags('Ecosystem: ZYRO AI, Student, Business & Encrypted Media')
@ApiBearerAuth()
@UseGuards(JwtAuthGuard)
@Controller('ecosystem')
export class EcosystemController {
  private readonly storageDir = path.resolve(process.env.LOCAL_STORAGE_PATH || './storage/media');

  constructor(
    private readonly prisma: PrismaService,
    private readonly redis: RedisService,
  ) {
    if (!fs.existsSync(this.storageDir)) {
      fs.mkdirSync(this.storageDir, { recursive: true });
    }
  }

  private async assertMediaAccess(mediaId: string, userId: string, deviceId: string) {
    const record = await this.prisma.mediaAttachment.findUnique({
      where: { id: mediaId },
      include: {
        keyEnvelopes: {
          where: { recipientUserId: userId, recipientDeviceId: deviceId },
          select: { id: true },
        },
      },
    });
    if (!record || record.deletedAt) {
      throw new NotFoundException('Media not found.');
    }

    // Verify requesting device is still active and belongs to userId
    const device = await this.prisma.device.findFirst({
      where: { id: deviceId, userId, isRevoked: false },
      select: { id: true },
    });
    if (!device) {
      throw new ForbiddenException('Device is revoked or unauthorized.');
    }

    // V2.1 FIX: When media is linked to a conversation, ALWAYS require CURRENT active membership!
    // Removed members MUST NOT retain download access via stale MediaKeyEnvelope rows.
    if (record.conversationId) {
      const member = await this.prisma.conversationMember.findUnique({
        where: { conversationId_userId: { conversationId: record.conversationId, userId } },
      });
      if (!member) {
        throw new ForbiddenException('You are no longer a member of this conversation.');
      }
      return record;
    }

    if (record.ownerId === userId) return record;
    if (record.keyEnvelopes.length > 0) return record;

    throw new ForbiddenException('You are not authorized to access this private attachment.');
  }

  // --- ZYRO AI Provider Abstraction (Explicit Consent + Rate Limit + Cost Tracking) ---
  @Post('ai/assist')
  async aiAssist(
    @CurrentUser() user: AuthUserPayload,
    @Body()
    body: {
      task: 'chat' | 'summarize' | 'rewrite' | 'translate' | 'reply_suggestions' | 'extract_tasks' | 'scam_check' | 'link_check';
      prompt: string;
      targetLocale?: string;
      explicitConsent: boolean;
    },
  ) {
    if (body.explicitConsent !== true) {
      throw new ForbiddenException(
        'Explicit user consent is required before ZYRO AI processes any content. Private conversations are never sent automatically.',
      );
    }

    const dbUser = await this.prisma.user.findUnique({ where: { id: user.sub }, select: { aiEnabled: true } });
    if (!dbUser?.aiEnabled) {
      throw new ForbiddenException('ZYRO AI is disabled in your account settings.');
    }

    // Per-user AI rate limit: max 30 requests per minute
    const rate = await this.redis.incrWithExpiry(`ai_rate:${user.sub}`, 60);
    if (rate > 30) {
      throw new ForbiddenException('ZYRO AI rate limit exceeded. Please wait a minute before trying again.');
    }

    const provider = process.env.AI_PROVIDER || 'local_heuristic';
    const text = (body.prompt || '').trim();
    if (!text) throw new BadRequestException('Prompt cannot be empty.');
    if (text.length > 16000) throw new BadRequestException('Prompt exceeds maximum allowed length (16,000 chars).');

    // External OpenAI-compatible provider when explicitly configured
    if (provider === 'openai_compatible' && process.env.AI_API_KEY && process.env.AI_API_BASE_URL) {
      try {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 15000);
        const res = await fetch(`${process.env.AI_API_BASE_URL.replace(/\/$/, '')}/chat/completions`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${process.env.AI_API_KEY}`,
          },
          body: JSON.stringify({
            model: process.env.AI_MODEL || 'gpt-4o-mini',
            messages: [
              { role: 'system', content: 'You are ZYRO AI inside ZYRO Connect. Be concise, accurate, and privacy-respecting.' },
              { role: 'user', content: `[Task: ${body.task}${body.targetLocale ? `, Target: ${body.targetLocale}` : ''}]\n${text}` },
            ],
          }),
          signal: controller.signal,
        });
        clearTimeout(timeout);
        if (res.ok) {
          const data: any = await res.json();
          const responseText = data.choices?.[0]?.message?.content ?? 'No response.';
          await this.prisma.aiUsageLog.create({
            data: {
              userId: user.sub,
              task: body.task,
              provider: 'openai_compatible',
              inputChars: text.length,
              outputChars: responseText.length,
              estimatedCostUsd: Number((((text.length + responseText.length) / 4000) * 0.0006).toFixed(6)),
            },
          });
          return {
            provider: 'configured_external_ai',
            task: body.task,
            response: responseText,
            privacyNote: 'Processed via configured external AI provider after explicit consent.',
          };
        }
      } catch {
        // Fall through transparently to local mode
      }
    }

    const detectedLang = detectLanguageHeuristic(text);
    const scam = analyzeMessageForScam(text);
    let resultPayload: any;

    if (body.task === 'scam_check' || body.task === 'link_check') {
      const urls = text.match(/https?:\/\/[^\s]+/gi) || [];
      const suspiciousLinks = urls.filter((u) => /bit\.ly|tinyurl|free-|kyc|verify-account|claim-|@|http:\/\//i.test(u));
      resultPayload = {
        provider: 'local_on_server_heuristic',
        task: body.task,
        detectedLanguage: detectedLang,
        scamAnalysis: scam,
        suspiciousLinks,
        response:
          scam.level === 'SAFE' && suspiciousLinks.length === 0
            ? 'No common phishing, OTP-theft, or suspicious link patterns detected by local heuristics.'
            : `Risk level: ${scam.level} (score ${scam.score}/100). Findings: ${scam.findings.map((f) => f.label).join('; ')}${suspiciousLinks.length ? ` | Suspicious links: ${suspiciousLinks.join(', ')}` : ''}.`,
        privacyNote: 'Analyzed locally without calling any external AI provider.',
      };
    } else if (body.task === 'rewrite') {
      const cleaned = text.replace(/\s+/g, ' ').replace(/^\w/, (c) => c.toUpperCase());
      const polished = /[.!?]$/.test(cleaned) ? cleaned : `${cleaned}.`;
      resultPayload = {
        provider: 'local_heuristic',
        task: body.task,
        response: `Suggested polished draft:\n"${polished}"\n\nTip: Configure AI_API_KEY in .env for advanced neural rewriting.`,
        privacyNote: 'No external AI provider configured — processed locally without third-party transmission.',
      };
    } else if (body.task === 'reply_suggestions') {
      resultPayload = {
        provider: 'local_heuristic',
        task: body.task,
        suggestions: [
          'Got it, thanks for the update!',
          'Sounds good — let me check and get back to you shortly.',
          'Can we discuss this in detail a bit later today?',
        ],
        response: 'Generated 3 quick reply suggestions (local mode).',
        privacyNote: 'No external AI provider configured — processed locally.',
      };
    } else if (body.task === 'extract_tasks') {
      const lines = text
        .split(/[\n.!?]+/)
        .map((l) => l.trim())
        .filter((l) => l.length > 4 && /(need|please|submit|send|meet|call|finish|deadline|tomorrow|by )/i.test(l));
      resultPayload = {
        provider: 'local_heuristic',
        task: body.task,
        tasks: lines,
        response: lines.length
          ? `Extracted ${lines.length} potential action item(s):\n${lines.map((l) => `• ${l}`).join('\n')}`
          : 'No clear action items detected in the selected text.',
        privacyNote: 'Processed locally.',
      };
    } else if (body.task === 'summarize') {
      const sentences = text.split(/(?<=[.!?])\s+/).filter(Boolean);
      const summary = sentences.slice(0, 2).join(' ') || text.slice(0, 180);
      resultPayload = {
        provider: 'local_heuristic',
        task: body.task,
        response: `Summary (${sentences.length} sentence(s) analyzed locally):\n${summary}`,
        privacyNote: 'Processed locally. Connect AI_API_KEY for full LLM summarization.',
      };
    } else if (body.task === 'translate') {
      resultPayload = {
        provider: 'local_heuristic',
        task: body.task,
        detectedLanguage: detectedLang,
        targetLocale: body.targetLocale || 'en',
        response: `[Detected: ${detectedLang} → Target: ${body.targetLocale || 'en'}]\nOriginal preserved: "${text}"\n\nLive neural translation requires configuring AI_PROVIDER and AI_API_KEY in .env.`,
        privacyNote: 'Processed locally without external transmission.',
      };
    } else {
      resultPayload = {
        provider: 'local_heuristic',
        task: body.task,
        detectedLanguage: detectedLang,
        response: `ZYRO AI (Local Mode) received your request: "${text.slice(0, 120)}".\n\nNo external AI API key is currently configured, so your data stayed inside this server. Configure AI_PROVIDER=openai_compatible, AI_API_BASE_URL, and AI_API_KEY in .env to enable full LLM responses.`,
        privacyNote: 'Zero third-party data transfer in local mode.',
      };
    }

    await this.prisma.aiUsageLog.create({
      data: {
        userId: user.sub,
        task: body.task,
        provider: resultPayload.provider,
        inputChars: text.length,
        outputChars: String(resultPayload.response || '').length,
        estimatedCostUsd: 0,
      },
    });

    return resultPayload;
  }

  @Get('ai/usage')
  async getAiUsage(@CurrentUser() user: AuthUserPayload) {
    const logs = await this.prisma.aiUsageLog.findMany({
      where: { userId: user.sub },
      orderBy: { createdAt: 'desc' },
      take: 30,
    });
    const totalCost = logs.reduce((acc, l) => acc + l.estimatedCostUsd, 0);
    return { count: logs.length, totalEstimatedCostUsd: Number(totalCost.toFixed(6)), recent: logs };
  }

  // --- Student Mode ---
  @Get('student/workspace')
  async getStudentWorkspace(@CurrentUser() user: AuthUserPayload) {
    return this.prisma.studentWorkspace.findMany({
      where: { userId: user.sub },
      include: { tasks: { orderBy: { createdAt: 'desc' } }, notes: { orderBy: { updatedAt: 'desc' } } },
    });
  }

  @Post('student/workspace')
  async createStudentWorkspace(
    @CurrentUser() user: AuthUserPayload,
    @Body() body: { institution: string; course: string; semester?: string },
  ) {
    await this.prisma.user.update({ where: { id: user.sub }, data: { accountMode: 'STUDENT' } });
    return this.prisma.studentWorkspace.create({
      data: { userId: user.sub, institution: body.institution, course: body.course, semester: body.semester || '1' },
      include: { tasks: true, notes: true },
    });
  }

  @Post('student/workspace/:id/tasks')
  async addStudentTask(
    @CurrentUser() user: AuthUserPayload,
    @Param('id') workspaceId: string,
    @Body() body: { subject: string; title: string; dueDate?: string },
  ) {
    const ws = await this.prisma.studentWorkspace.findFirst({ where: { id: workspaceId, userId: user.sub } });
    if (!ws) throw new NotFoundException('Workspace not found');
    return this.prisma.studentTask.create({
      data: { workspaceId, subject: body.subject, title: body.title, dueDate: body.dueDate ? new Date(body.dueDate) : null },
    });
  }

  @Patch('student/tasks/:taskId/toggle')
  async toggleStudentTask(@CurrentUser() user: AuthUserPayload, @Param('taskId') taskId: string) {
    const task = await this.prisma.studentTask.findFirst({
      where: { id: taskId, workspace: { userId: user.sub } },
    });
    if (!task) throw new NotFoundException('Task not found');
    return this.prisma.studentTask.update({ where: { id: taskId }, data: { isCompleted: !task.isCompleted } });
  }

  @Post('student/workspace/:id/notes')
  async addStudentNote(
    @CurrentUser() user: AuthUserPayload,
    @Param('id') workspaceId: string,
    @Body() body: { subject: string; title: string; content: string },
  ) {
    const ws = await this.prisma.studentWorkspace.findFirst({ where: { id: workspaceId, userId: user.sub } });
    if (!ws) throw new NotFoundException('Workspace not found');
    return this.prisma.studentNote.create({
      data: { workspaceId, subject: body.subject, title: body.title, content: body.content },
    });
  }

  // --- Business Mode ---
  @Get('business/profile')
  async getBusinessProfile(@CurrentUser() user: AuthUserPayload) {
    return this.prisma.businessProfile.findUnique({
      where: { userId: user.sub },
      include: { products: { orderBy: { createdAt: 'desc' } }, quickReplies: true },
    });
  }

  @Post('business/profile')
  async upsertBusinessProfile(
    @CurrentUser() user: AuthUserPayload,
    @Body()
    body: {
      businessName: string;
      category: string;
      description?: string;
      operatingHours?: string;
      greetingMessage?: string;
      awayMessage?: string;
      website?: string;
      address?: string;
      zyroEcosystemTag?: string;
    },
  ) {
    await this.prisma.user.update({ where: { id: user.sub }, data: { accountMode: 'BUSINESS' } });
    return this.prisma.businessProfile.upsert({
      where: { userId: user.sub },
      update: body,
      create: { userId: user.sub, ...body },
      include: { products: true, quickReplies: true },
    });
  }

  @Post('business/products')
  async addProduct(
    @CurrentUser() user: AuthUserPayload,
    @Body() body: { name: string; description?: string; priceInr: number; imageUrl?: string; inStock?: boolean },
  ) {
    const bp = await this.prisma.businessProfile.findUnique({ where: { userId: user.sub } });
    if (!bp) throw new BadRequestException('Create a business profile first.');
    return this.prisma.businessProduct.create({
      data: {
        businessId: bp.id,
        name: body.name,
        description: body.description ?? '',
        priceInr: Number(body.priceInr),
        imageUrl: body.imageUrl,
        inStock: body.inStock ?? true,
      },
    });
  }

  @Post('business/quick-replies')
  async addQuickReply(
    @CurrentUser() user: AuthUserPayload,
    @Body() body: { shortcut: string; message: string },
  ) {
    const bp = await this.prisma.businessProfile.findUnique({ where: { userId: user.sub } });
    if (!bp) throw new BadRequestException('Create a business profile first.');
    return this.prisma.businessQuickReply.upsert({
      where: { businessId_shortcut: { businessId: bp.id, shortcut: body.shortcut } },
      update: { message: body.message },
      create: { businessId: bp.id, shortcut: body.shortcut, message: body.message },
    });
  }

  // --- Hardened Encrypted Media Upload, Key Wrapping & Authorized Download (V2 Phase 2) ---
  @Post('media/upload')
  @UseInterceptors(FileInterceptor('file', { limits: { fileSize: MAX_UPLOAD_BYTES } }))
  async uploadMedia(
    @CurrentUser() user: AuthUserPayload,
    @UploadedFile() file: Express.Multer.File,
    @Body() body: { isEncrypted?: string; iv?: string; conversationId?: string; algorithm?: string; originalMimeType?: string; sha256?: string },
  ) {
    if (!file || !file.buffer) throw new BadRequestException('No file uploaded.');

    // Enforce client-side encryption for private uploads
    if (body.isEncrypted === 'false') {
      throw new BadRequestException('Unencrypted media uploads are rejected. Encrypt bytes client-side before uploading.');
    }
    if (!body.iv || !body.iv.trim()) {
      throw new BadRequestException('Encrypted media uploads must include the Base64 AES-GCM IV.');
    }

    const safeName = path.basename(file.originalname || 'attachment.bin').replace(/[^a-zA-Z0-9._-]/g, '_');
    const ext = path.extname(safeName).toLowerCase();
    if (BLOCKED_EXTENSIONS.has(ext)) {
      throw new BadRequestException(`File extension "${ext}" is blocked for security reasons.`);
    }

    const declaredMime = (body.originalMimeType || file.mimetype || 'application/octet-stream').toLowerCase();
    if (!ALLOWED_MEDIA_MIME_PREFIXES.some((p) => declaredMime.startsWith(p))) {
      throw new BadRequestException(`Unsupported MIME type "${declaredMime}".`);
    }

    if (hasDangerousMagicBytes(file.buffer)) {
      throw new BadRequestException('Upload rejected: detected unencrypted executable or active HTML/SVG signature.');
    }

    // Verify membership if tied to a conversation
    if (body.conversationId) {
      const member = await this.prisma.conversationMember.findUnique({
        where: { conversationId_userId: { conversationId: body.conversationId, userId: user.sub } },
      });
      if (!member) {
        throw new ForbiddenException('Cannot attach media to a conversation you are not a member of.');
      }
    }

    // Enforce per-user storage quota
    const dbUser = await this.prisma.user.findUnique({
      where: { id: user.sub },
      select: { storageQuotaBytes: true, storageUsedBytes: true },
    });
    if (dbUser && dbUser.storageUsedBytes + file.size > dbUser.storageQuotaBytes) {
      throw new ForbiddenException('Storage quota exceeded.');
    }

    const computedSha256 = crypto.createHash('sha256').update(file.buffer).digest('hex');
    if (body.sha256 && body.sha256.toLowerCase() !== computedSha256) {
      throw new BadRequestException('Media integrity mismatch: SHA-256 digest does not match uploaded ciphertext.');
    }

    const storageKey = `${crypto.randomUUID()}.enc`;
    const filePath = path.join(this.storageDir, storageKey);
    fs.writeFileSync(filePath, file.buffer, { mode: 0o600 });

    const record = await this.prisma.mediaAttachment.create({
      data: {
        ownerId: user.sub,
        conversationId: body.conversationId || null,
        fileName: safeName,
        mimeType: declaredMime,
        sizeBytes: file.size,
        storageKey,
        isEncrypted: true,
        envelopeVersion: 2,
        algorithm: body.algorithm || 'MEDIA-AES-256-GCM+ECDH-P256-WRAP',
        iv: body.iv.trim(),
        sha256: computedSha256,
      },
    });

    await this.prisma.user.update({
      where: { id: user.sub },
      data: { storageUsedBytes: { increment: file.size } },
    });

    return {
      ...record,
      // Never expose raw disk storageKey paths as predictable URLs
      downloadPath: `/api/ecosystem/media/${record.id}`,
    };
  }

  @Post('media/:id/keys')
  async distributeMediaKeys(
    @CurrentUser() user: AuthUserPayload,
    @Param('id') mediaId: string,
    @Body()
    body: {
      senderPublicKeyJwk: string;
      envelopes: Array<{ recipientUserId: string; recipientDeviceId: string; wrappedKey: string; wrapIv: string }>;
    },
  ) {
    const media = await this.prisma.mediaAttachment.findUnique({ where: { id: mediaId } });
    if (!media || media.deletedAt) throw new NotFoundException('Media not found.');
    if (media.ownerId !== user.sub) {
      throw new ForbiddenException('Only the attachment owner can distribute decryption keys.');
    }
    if (!body.envelopes?.length) {
      throw new BadRequestException('At least one media key envelope is required.');
    }

    // 1. Validate senderPublicKeyJwk has no private "d" parameter AND matches registered sender device identity key
    let parsedPub: any;
    try {
      parsedPub = JSON.parse(body.senderPublicKeyJwk);
    } catch {
      throw new BadRequestException('senderPublicKeyJwk must be valid JSON.');
    }
    if (!parsedPub || parsedPub.kty !== 'EC' || parsedPub.crv !== 'P-256' || 'd' in parsedPub) {
      throw new BadRequestException('senderPublicKeyJwk must be a valid public ECDH P-256 JWK (never include "d").');
    }

    const senderDevice = await this.prisma.device.findFirst({
      where: { id: user.deviceId, userId: user.sub, isRevoked: false },
      select: { id: true, identityKeyPub: true },
    });
    if (!senderDevice) {
      throw new ForbiddenException('Sender device is revoked or invalid.');
    }
    if (
      !senderDevice.identityKeyPub.includes('"pending"') &&
      !senderDevice.identityKeyPub.includes('"adminPortal"')
    ) {
      try {
        if (canonicalPubKey(senderDevice.identityKeyPub) !== canonicalPubKey(body.senderPublicKeyJwk)) {
          throw new ForbiddenException('senderPublicKeyJwk does not match the authenticated sender device identity key.');
        }
      } catch (err) {
        if (err instanceof ForbiddenException) throw err;
        throw new BadRequestException('Invalid registered sender device public key.');
      }
    }

    // 2. Reject duplicate recipientDeviceId entries
    const seenDevices = new Set<string>();
    for (const env of body.envelopes) {
      if (!env.recipientUserId || !env.recipientDeviceId || !env.wrappedKey?.trim() || !env.wrapIv?.trim()) {
        throw new BadRequestException('Each media key envelope must include recipientUserId, recipientDeviceId, wrappedKey, and wrapIv.');
      }
      if (seenDevices.has(env.recipientDeviceId)) {
        throw new BadRequestException(`Duplicate recipientDeviceId rejected: ${env.recipientDeviceId}`);
      }
      seenDevices.add(env.recipientDeviceId);
    }

    // 3. Validate conversation membership when media is tied to a conversation
    if (media.conversationId) {
      const members = await this.prisma.conversationMember.findMany({
        where: { conversationId: media.conversationId },
        select: { userId: true },
      });
      const memberSet = new Set(members.map((m) => m.userId));
      for (const env of body.envelopes) {
        if (!memberSet.has(env.recipientUserId)) {
          throw new ForbiddenException(`Recipient user ${env.recipientUserId} is not a member of this conversation.`);
        }
      }
    }

    // 4. Validate every recipientDeviceId belongs to stated recipientUserId and is NOT revoked
    const deviceIds = [...seenDevices];
    const validDevices = await this.prisma.device.findMany({
      where: { id: { in: deviceIds }, isRevoked: false },
      select: { id: true, userId: true },
    });
    const deviceOwnerMap = new Map(validDevices.map((d) => [d.id, d.userId]));
    for (const env of body.envelopes) {
      if (deviceOwnerMap.get(env.recipientDeviceId) !== env.recipientUserId) {
        throw new BadRequestException(
          `Recipient device ${env.recipientDeviceId} is revoked or does not belong to user ${env.recipientUserId}.`,
        );
      }
    }

    // 5. Atomic key distribution via Prisma transaction
    const stored = await this.prisma.$transaction(
      body.envelopes.map((env) =>
        this.prisma.mediaKeyEnvelope.upsert({
          where: { mediaId_recipientDeviceId: { mediaId, recipientDeviceId: env.recipientDeviceId } },
          update: {
            senderPublicKeyJwk: body.senderPublicKeyJwk,
            wrappedKey: env.wrappedKey,
            wrapIv: env.wrapIv,
          },
          create: {
            mediaId,
            senderUserId: user.sub,
            senderDeviceId: user.deviceId,
            senderPublicKeyJwk: body.senderPublicKeyJwk,
            recipientUserId: env.recipientUserId,
            recipientDeviceId: env.recipientDeviceId,
            wrappedKey: env.wrappedKey,
            wrapIv: env.wrapIv,
          },
        }),
      ),
    );
    return { storedCount: stored.length, mediaId };
  }

  @Get('media/:id/key')
  async getMyMediaKey(@CurrentUser() user: AuthUserPayload, @Param('id') mediaId: string) {
    await this.assertMediaAccess(mediaId, user.sub, user.deviceId);
    const envelope = await this.prisma.mediaKeyEnvelope.findUnique({
      where: { mediaId_recipientDeviceId: { mediaId, recipientDeviceId: user.deviceId } },
    });
    if (!envelope) {
      throw new NotFoundException('No media key envelope wrapped for this device.');
    }
    return envelope;
  }

  @Get('media/:id/signed-url')
  async createSignedDownloadUrl(@CurrentUser() user: AuthUserPayload, @Param('id') id: string) {
    const record = await this.assertMediaAccess(id, user.sub, user.deviceId);
    const expiresAtMs = Date.now() + 60_000;
    const sig = signMediaToken(record.id, user.sub, user.deviceId, expiresAtMs);
    return {
      mediaId: record.id,
      url: `/api/ecosystem/media/${record.id}?exp=${expiresAtMs}&sig=${sig}`,
      expiresAt: new Date(expiresAtMs).toISOString(),
      sha256: record.sha256,
      iv: record.iv,
      isEncrypted: record.isEncrypted,
    };
  }

  @Get('media/gallery/me')
  async listMyMedia(@CurrentUser() user: AuthUserPayload) {
    const dbUser = await this.prisma.user.findUnique({
      where: { id: user.sub },
      select: { storageQuotaBytes: true, storageUsedBytes: true },
    });
    const items = await this.prisma.mediaAttachment.findMany({
      where: { ownerId: user.sub, deletedAt: null },
      orderBy: { createdAt: 'desc' },
      take: 50,
      select: {
        id: true,
        fileName: true,
        mimeType: true,
        sizeBytes: true,
        isEncrypted: true,
        algorithm: true,
        conversationId: true,
        createdAt: true,
      },
    });
    return { quota: dbUser, items };
  }

  @Get('media/:id')
  async downloadMedia(
    @CurrentUser() user: AuthUserPayload,
    @Param('id') id: string,
    @Query('exp') exp: string | undefined,
    @Query('sig') sig: string | undefined,
    @Res() res: Response,
  ) {
    const record = await this.assertMediaAccess(id, user.sub, user.deviceId);
    if (exp || sig) {
      const ok = verifyMediaToken(record.id, user.sub, user.deviceId, Number(exp), sig || '');
      if (!ok) {
        throw new ForbiddenException('Signed media download URL is invalid, expired, or bound to a different device.');
      }
    }
    const filePath = path.join(this.storageDir, path.basename(record.storageKey));
    if (!fs.existsSync(filePath)) throw new NotFoundException('Media file missing on disk.');

    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('X-Zyro-Encrypted', record.isEncrypted ? 'true' : 'false');
    res.setHeader('X-Zyro-Iv', record.iv || '');
    res.setHeader('X-Zyro-Sha256', record.sha256 || '');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'private, no-store');
    res.sendFile(filePath);
  }

  @Delete('media/:id')
  async deleteMedia(@CurrentUser() user: AuthUserPayload, @Param('id') id: string) {
    const record = await this.prisma.mediaAttachment.findUnique({ where: { id } });
    if (!record || record.deletedAt) throw new NotFoundException('Media not found.');
    if (record.ownerId !== user.sub) {
      throw new ForbiddenException('Only the media owner can delete this attachment.');
    }
    const filePath = path.join(this.storageDir, path.basename(record.storageKey));
    if (fs.existsSync(filePath)) {
      fs.unlinkSync(filePath);
    }

    // Atomic delete: scrub all MediaKeyEnvelope rows, mark deleted, and safely clamp storageUsedBytes >= 0
    await this.prisma.$transaction(async (tx) => {
      await tx.mediaKeyEnvelope.deleteMany({ where: { mediaId: id } });
      await tx.mediaAttachment.update({
        where: { id },
        data: { deletedAt: new Date() },
      });
      const u = await tx.user.findUnique({ where: { id: user.sub }, select: { storageUsedBytes: true } });
      const nextUsed = Math.max(0, (u?.storageUsedBytes ?? 0) - record.sizeBytes);
      await tx.user.update({ where: { id: user.sub }, data: { storageUsedBytes: nextUsed } });
    });

    return { deleted: true, id, envelopesCleaned: true };
  }
}
