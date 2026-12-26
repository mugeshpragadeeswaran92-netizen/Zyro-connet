import { Body, Controller, Get, Param, Post, Put, Query, UseGuards } from '@nestjs/common';
import { ApiBearerAuth, ApiTags } from '@nestjs/swagger';
import { AdminRole } from '@prisma/client';
import { AuthUserPayload, CurrentUser, JwtAuthGuard, RequireMfa, Roles, RolesGuard } from '../common/auth.guards';
import { PqcService } from './pqc.service';

@ApiTags('V2.5 Post-Quantum Security, Key Transparency & Monitoring')
@ApiBearerAuth()
@UseGuards(JwtAuthGuard)
@Controller('pqc')
export class PqcController {
  constructor(private readonly pqc: PqcService) {}

  @Post('device-identity')
  registerIdentity(
    @CurrentUser() user: AuthUserPayload,
    @Body()
    body: {
      xwingPublicKeyB64: string;
      mlKem768PublicKeyB64: string;
      mlDsa65PublicKeyB64: string;
      keyPackageB64?: string;
      mlDsaSigB64: string;
      ecdsaMigrationSigB64?: string;
      rotationSigFromPrevMlDsaB64?: string;
      securityProfile?: 'CLASSICAL_V2' | 'HYBRID_PQ_PREFERRED' | 'HYBRID_PQ_REQUIRED';
    },
  ) {
    return this.pqc.registerOrRotatePqcIdentity({
      userId: user.sub,
      deviceId: user.deviceId,
      ...body,
    });
  }

  @Get('users/:userId/keys')
  getUserKeys(@Param('userId') userId: string) {
    return this.pqc.getDevicePqcKeys(userId);
  }

  @Get('transparency/verify')
  verifyTransparency() {
    return this.pqc.verifyTransparencyChain();
  }

  @Get('transparency/checkpoint')
  getCheckpoint() {
    return this.pqc.getLatestCheckpoint();
  }

  @Put('conversations/:conversationId/policy')
  setPolicy(
    @CurrentUser() user: AuthUserPayload,
    @Param('conversationId') conversationId: string,
    @Body()
    body: {
      securityProfile: 'CLASSICAL_V2' | 'HYBRID_PQ_PREFERRED' | 'HYBRID_PQ_REQUIRED';
      mlsCipherSuite?: string;
    },
  ) {
    return this.pqc.setConversationPolicy({
      conversationId,
      userId: user.sub,
      securityProfile: body.securityProfile,
      mlsCipherSuite: body.mlsCipherSuite,
    });
  }

  @Get('conversations/:conversationId/policy')
  getPolicy(@CurrentUser() user: AuthUserPayload, @Param('conversationId') conversationId: string) {
    return this.pqc.getConversationPolicy(conversationId, user.sub);
  }

  @Post('conversations/:conversationId/mls/epoch')
  commitMlsEpoch(
    @CurrentUser() user: AuthUserPayload,
    @Param('conversationId') conversationId: string,
    @Body()
    body: {
      epoch: number;
      cipherSuite?: string;
      commitB64?: string;
      welcomeB64?: string;
      groupInfoB64?: string;
      senderMlsSigB64?: string;
      actionType?: 'ADD' | 'REMOVE' | 'UPDATE';
    },
  ) {
    return this.pqc.commitMlsEpoch({
      conversationId,
      userId: user.sub,
      deviceId: user.deviceId,
      ...body,
    });
  }

  @Get('conversations/:conversationId/mls/epochs')
  getMlsEpochs(
    @CurrentUser() user: AuthUserPayload,
    @Param('conversationId') conversationId: string,
    @Query('sinceEpoch') sinceEpoch?: string,
  ) {
    return this.pqc.getMlsEpochStates(
      conversationId,
      userIdOrUndefined(user.sub),
      sinceEpoch !== undefined ? Number(sinceEpoch) : undefined,
    );
  }

  @Post('drive/:fileRecordId/manifest')
  recordManifest(
    @CurrentUser() user: AuthUserPayload,
    @Param('fileRecordId') fileRecordId: string,
    @Body()
    body: {
      encryptedManifestB64: string;
      chunkCount: number;
      chunkSizeBytes: number;
      finalTagSha384: string;
      encryptionProfile?: string;
      contentVersion?: number;
    },
  ) {
    return this.pqc.recordDriveManifestIntegrity({
      userId: user.sub,
      fileRecordId,
      ...body,
    });
  }

  @Post('drive/:fileRecordId/manifest/verify')
  verifyManifest(
    @CurrentUser() user: AuthUserPayload,
    @Param('fileRecordId') fileRecordId: string,
    @Body() body: { reportedFinalTagSha384: string },
  ) {
    return this.pqc.verifyDriveManifestIntegrity(user.sub, fileRecordId, body.reportedFinalTagSha384);
  }

  @Put('recovery')
  upsertRecovery(@CurrentUser() user: AuthUserPayload, @Body() body: Record<string, any>) {
    return this.pqc.upsertRecoveryMetadata(user.sub, body);
  }

  @Get('recovery')
  getRecovery(@CurrentUser() user: AuthUserPayload) {
    return this.pqc.getRecoveryMetadata(user.sub);
  }

  @Get('admin/security-dashboard')
  @UseGuards(RolesGuard)
  @Roles(AdminRole.SUPER_ADMIN, AdminRole.SECURITY_ADMIN)
  @RequireMfa()
  getAdminDashboard() {
    return this.pqc.getAdminSecurityDashboard();
  }
}

function userIdOrUndefined(id: string): string {
  return id;
}
