import { Body, Controller, Delete, Get, Param, Post, UseGuards } from '@nestjs/common';
import { ApiBearerAuth, ApiTags } from '@nestjs/swagger';
import { AuthUserPayload, CurrentUser, JwtAuthGuard } from '../common/auth.guards';
import { DriveService } from './drive.service';

@ApiTags('V2.4 Hybrid Storage: Google Drive, 1 GB Quota & Encrypted Backups')
@ApiBearerAuth()
@UseGuards(JwtAuthGuard)
@Controller('drive')
export class DriveController {
  constructor(private readonly drive: DriveService) {}

  @Get('status')
  getStatus(@CurrentUser() user: AuthUserPayload) {
    return this.drive.getConnectionStatus(user.sub);
  }

  @Post('oauth/start')
  startOAuth(
    @CurrentUser() user: AuthUserPayload,
    @Body()
    body: {
      purpose: 'SIGN_IN' | 'DRIVE_CONNECT';
      redirectUri: string;
      scopes?: string[];
      consentAccepted?: boolean;
    },
  ) {
    return this.drive.startOAuthFlow({
      userId: user.sub,
      purpose: body.purpose,
      redirectUri: body.redirectUri,
      requestedScopes: body.scopes,
      consentAccepted: body.consentAccepted,
    });
  }

  @Post('oauth/callback')
  completeOAuth(
    @CurrentUser() user: AuthUserPayload,
    @Body()
    body: {
      purpose: 'SIGN_IN' | 'DRIVE_CONNECT';
      code: string;
      state: string;
      nonce?: string;
      consentVersion?: string;
    },
  ) {
    return this.drive.completeOAuthFlow({
      userId: user.sub,
      purpose: body.purpose,
      code: body.code,
      state: body.state,
      nonce: body.nonce,
      consentVersion: body.consentVersion,
    });
  }

  @Post('disconnect')
  disconnect(@CurrentUser() user: AuthUserPayload) {
    return this.drive.disconnectDrive(user.sub);
  }

  @Get('quota')
  getQuota(@CurrentUser() user: AuthUserPayload) {
    return this.drive.getStorageQuotaSummary(user.sub);
  }

  @Post('quota/cleanup')
  cleanupFragments(@CurrentUser() user: AuthUserPayload) {
    return this.drive.cleanupExpiredFragments(user.sub);
  }

  @Post('uploads/init')
  initUpload(
    @CurrentUser() user: AuthUserPayload,
    @Body()
    body: {
      conversationId?: string;
      category: 'UPLOADED_MEDIA' | 'SAVED_FILE' | 'ENCRYPTED_BACKUP';
      fileName: string;
      mimeType: string;
      sizeBytes: number;
      isEncrypted: boolean;
      iv: string;
      sha256: string;
      envelopeVersion?: number;
      algorithm?: string;
      aadEncoding?: string;
      clientFileId?: string;
    },
  ) {
    return this.drive.initiateEncryptedUpload({
      userId: user.sub,
      deviceId: user.deviceId,
      ...body,
    });
  }

  @Post('uploads/:id/commit')
  commitUpload(
    @CurrentUser() user: AuthUserPayload,
    @Param('id') fileRecordId: string,
    @Body() body: { driveFileId: string },
  ) {
    return this.drive.commitEncryptedUpload({
      userId: user.sub,
      fileRecordId,
      driveFileId: body.driveFileId,
    });
  }

  @Post('uploads/:id/abort')
  abortUpload(@CurrentUser() user: AuthUserPayload, @Param('id') fileRecordId: string) {
    return this.drive.abortUpload(user.sub, fileRecordId);
  }

  @Post('files/:id/share')
  shareFile(
    @CurrentUser() user: AuthUserPayload,
    @Param('id') fileRecordId: string,
    @Body()
    body: {
      senderPublicKeyJwk: string;
      senderPqcFingerprint?: string;
      algorithm?: string;
      envelopes: Array<{
        recipientUserId: string;
        recipientDeviceId: string;
        wrappedKey: string;
        wrapIv: string;
        kemCiphertextB64?: string;
        algorithm?: string;
        aadEncoding?: string;
      }>;
    },
  ) {
    return this.drive.shareAndDistributeFileKeys({
      userId: user.sub,
      deviceId: user.deviceId,
      fileRecordId,
      senderPublicKeyJwk: body.senderPublicKeyJwk,
      senderPqcFingerprint: body.senderPqcFingerprint,
      algorithm: body.algorithm,
      envelopes: body.envelopes,
    });
  }

  @Get('files/:id/access')
  getFileAccess(@CurrentUser() user: AuthUserPayload, @Param('id') fileRecordId: string) {
    return this.drive.getAuthorizedFileAccess(user.sub, user.deviceId, fileRecordId);
  }

  @Post('conversations/:conversationId/revoke/:targetUserId')
  revokeRemovedMember(
    @CurrentUser() user: AuthUserPayload,
    @Param('conversationId') conversationId: string,
    @Param('targetUserId') targetUserId: string,
  ) {
    return this.drive.revokeRemovedMemberPermissions(user.sub, conversationId, targetUserId);
  }

  @Delete('files/:id')
  deleteFile(@CurrentUser() user: AuthUserPayload, @Param('id') fileRecordId: string) {
    return this.drive.deleteDriveFile(user.sub, fileRecordId);
  }

  @Post('backups')
  registerBackup(@CurrentUser() user: AuthUserPayload, @Body() body: Record<string, any>) {
    return this.drive.registerBackupManifest(user.sub, body);
  }

  @Get('backups')
  listBackups(@CurrentUser() user: AuthUserPayload) {
    return this.drive.listBackupManifests(user.sub);
  }

  @Post('backups/:id/verify')
  verifyBackup(
    @CurrentUser() user: AuthUserPayload,
    @Param('id') manifestId: string,
    @Body() body: { reportedSha256?: string },
  ) {
    return this.drive.verifyBackupManifest(user.sub, manifestId, body?.reportedSha256);
  }

  @Post('backups/:id/restored')
  markRestored(@CurrentUser() user: AuthUserPayload, @Param('id') manifestId: string) {
    return this.drive.markBackupRestored(user.sub, manifestId);
  }
}
