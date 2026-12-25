import {
  BadRequestException,
  Body,
  Controller,
  ForbiddenException,
  Get,
  NotFoundException,
  Param,
  Patch,
  Post,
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
import { AuthUserPayload, CurrentUser, JwtAuthGuard } from '../common/auth.guards';
import { analyzeMessageForScam, detectLanguageHeuristic } from '@zyro/shared';

@ApiTags('Ecosystem: ZYRO AI, Student, Business & Media')
@ApiBearerAuth()
@UseGuards(JwtAuthGuard)
@Controller('ecosystem')
export class EcosystemController {
  private readonly storageDir = path.resolve(process.env.LOCAL_STORAGE_PATH || './storage/media');

  constructor(private readonly prisma: PrismaService) {
    if (!fs.existsSync(this.storageDir)) {
      fs.mkdirSync(this.storageDir, { recursive: true });
    }
  }

  // --- ZYRO AI Provider Abstraction (Explicit Consent Required!) ---
  @Post('ai/assist')
  async aiAssist(
    @CurrentUser() user: AuthUserPayload,
    @Body()
    body: {
      task: 'chat' | 'summarize' | 'rewrite' | 'translate' | 'reply_suggestions' | 'extract_tasks' | 'scam_check';
      prompt: string;
      targetLocale?: string;
      explicitConsent: boolean;
    },
  ) {
    if (!body.explicitConsent) {
      throw new ForbiddenException(
        'Explicit user consent is required before ZYRO AI processes any content. Private conversations are never sent automatically.',
      );
    }

    const dbUser = await this.prisma.user.findUnique({ where: { id: user.sub }, select: { aiEnabled: true } });
    if (!dbUser?.aiEnabled) {
      throw new ForbiddenException('ZYRO AI is disabled in your account settings.');
    }

    const provider = process.env.AI_PROVIDER || 'local_heuristic';
    const text = (body.prompt || '').trim();
    if (!text) throw new BadRequestException('Prompt cannot be empty.');

    // External LLM hook when API key is configured by the operator
    if (provider === 'openai_compatible' && process.env.AI_API_KEY && process.env.AI_API_BASE_URL) {
      try {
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
        });
        if (res.ok) {
          const data: any = await res.json();
          return {
            provider: 'configured_external_ai',
            task: body.task,
            response: data.choices?.[0]?.message?.content ?? 'No response.',
            privacyNote: 'Processed via configured external AI provider after explicit consent.',
          };
        }
      } catch {
        // Fall through to local processor
      }
    }

    // Transparent local processing mode (no external data transmission)
    const detectedLang = detectLanguageHeuristic(text);
    const scam = analyzeMessageForScam(text);

    if (body.task === 'scam_check') {
      return {
        provider: 'local_on_server_heuristic',
        task: body.task,
        detectedLanguage: detectedLang,
        scamAnalysis: scam,
        response:
          scam.level === 'SAFE'
            ? 'No common phishing, OTP-theft, or payment-scam patterns detected by local heuristics.'
            : `Risk level: ${scam.level} (score ${scam.score}/100). Findings: ${scam.findings.map((f) => f.label).join('; ')}.`,
        privacyNote: 'Analyzed locally without calling any external AI provider.',
      };
    }

    if (body.task === 'rewrite') {
      const cleaned = text.replace(/\s+/g, ' ').replace(/^\w/, (c) => c.toUpperCase());
      const polished = /[.!?]$/.test(cleaned) ? cleaned : `${cleaned}.`;
      return {
        provider: 'local_heuristic',
        task: body.task,
        response: `Suggested polished draft:\n"${polished}"\n\nTip: Configure AI_API_KEY in .env for advanced neural rewriting.`,
        privacyNote: 'No external AI provider configured — processed locally without third-party transmission.',
      };
    }

    if (body.task === 'reply_suggestions') {
      return {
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
    }

    if (body.task === 'extract_tasks') {
      const lines = text
        .split(/[\n.!?]+/)
        .map((l) => l.trim())
        .filter((l) => l.length > 4 && /(need|please|submit|send|meet|call|finish|deadline|tomorrow|by )/i.test(l));
      return {
        provider: 'local_heuristic',
        task: body.task,
        tasks: lines,
        response: lines.length
          ? `Extracted ${lines.length} potential action item(s):\n${lines.map((l) => `• ${l}`).join('\n')}`
          : 'No clear action items detected in the selected text.',
        privacyNote: 'Processed locally.',
      };
    }

    if (body.task === 'summarize') {
      const sentences = text.split(/(?<=[.!?])\s+/).filter(Boolean);
      const summary = sentences.slice(0, 2).join(' ') || text.slice(0, 180);
      return {
        provider: 'local_heuristic',
        task: body.task,
        response: `Summary (${sentences.length} sentence(s) analyzed locally):\n${summary}`,
        privacyNote: 'Processed locally. Connect AI_API_KEY for full LLM summarization.',
      };
    }

    if (body.task === 'translate') {
      return {
        provider: 'local_heuristic',
        task: body.task,
        detectedLanguage: detectedLang,
        targetLocale: body.targetLocale || 'en',
        response: `[Detected: ${detectedLang} → Target: ${body.targetLocale || 'en'}]\nOriginal preserved: "${text}"\n\nLive neural translation requires configuring an external translation/LLM provider (AI_API_KEY) in .env.`,
        privacyNote: 'Processed locally without external transmission.',
      };
    }

    return {
      provider: 'local_heuristic',
      task: body.task,
      detectedLanguage: detectedLang,
      response: `ZYRO AI (Local Mode) received your request: "${text.slice(0, 120)}".\n\nNo external AI API key is currently configured, so your data stayed inside this server. Configure AI_PROVIDER=openai_compatible, AI_API_BASE_URL, and AI_API_KEY in .env to enable full conversational LLM responses.`,
      privacyNote: 'Zero third-party data transfer in local mode.',
    };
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

  // --- Encrypted Media Upload & Authenticated Download ---
  @Post('media/upload')
  @UseInterceptors(FileInterceptor('file', { limits: { fileSize: 25 * 1024 * 1024 } }))
  async uploadMedia(
    @CurrentUser() user: AuthUserPayload,
    @UploadedFile() file: Express.Multer.File,
    @Body() body: { isEncrypted?: string; iv?: string },
  ) {
    if (!file) throw new BadRequestException('No file uploaded.');
    const storageKey = `${crypto.randomUUID()}.bin`;
    const filePath = path.join(this.storageDir, storageKey);
    fs.writeFileSync(filePath, file.buffer);
    const sha256 = crypto.createHash('sha256').update(file.buffer).digest('hex');

    const record = await this.prisma.mediaAttachment.create({
      data: {
        ownerId: user.sub,
        fileName: path.basename(file.originalname),
        mimeType: file.mimetype || 'application/octet-stream',
        sizeBytes: file.size,
        storageKey,
        isEncrypted: body.isEncrypted !== 'false',
        iv: body.iv,
        sha256,
      },
    });
    return record;
  }

  @Get('media/:id')
  async downloadMedia(@CurrentUser() _user: AuthUserPayload, @Param('id') id: string, @Res() res: Response) {
    const record = await this.prisma.mediaAttachment.findUnique({ where: { id } });
    if (!record) throw new NotFoundException('Media not found.');
    const filePath = path.join(this.storageDir, path.basename(record.storageKey));
    if (!fs.existsSync(filePath)) throw new NotFoundException('Media file missing on disk.');
    res.setHeader('Content-Type', record.mimeType);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.sendFile(filePath);
  }
}
