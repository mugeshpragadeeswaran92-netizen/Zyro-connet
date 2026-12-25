import { Body, Controller, Delete, Get, Param, Post, UseGuards } from '@nestjs/common';
import { ApiBearerAuth, ApiTags } from '@nestjs/swagger';
import { IsEmail, IsOptional, IsString, MinLength } from 'class-validator';
import { AuthService } from './auth.service';
import { CurrentUser, JwtAuthGuard, AuthUserPayload } from '../common/auth.guards';
import { RealtimeGateway } from '../realtime/realtime.gateway';

class RequestOtpDto {
  @IsString() countryCode: string;
  @IsString() phone: string;
}

class VerifyOtpDto {
  @IsString() countryCode: string;
  @IsString() phone: string;
  @IsString() otp: string;
  @IsOptional() @IsString() username?: string;
  @IsOptional() @IsString() displayName?: string;
  @IsOptional() @IsEmail() email?: string;
  @IsOptional() @IsString() deviceName?: string;
  @IsOptional() @IsString() deviceType?: string;
  @IsOptional() @IsString() identityKeyPub?: string;
  @IsOptional() @IsString() signingKeyPub?: string;
}

class EmailLoginDto {
  @IsEmail() email: string;
  @IsString() @MinLength(6) password: string;
  @IsOptional() @IsString() deviceName?: string;
  @IsOptional() @IsString() totpCode?: string;
  @IsOptional() @IsString() backupCode?: string;
}

class MfaSetupDto {
  @IsString() mfaSetupToken: string;
}

class MfaEnableDto {
  @IsString() mfaSetupToken: string;
  @IsString() totpCode: string;
  @IsOptional() @IsString() deviceName?: string;
}

class MfaVerifyDto {
  @IsString() mfaChallengeToken: string;
  @IsOptional() @IsString() totpCode?: string;
  @IsOptional() @IsString() backupCode?: string;
  @IsOptional() @IsString() deviceName?: string;
}

class RefreshDto {
  @IsString() refreshToken: string;
}

class CreateLinkDto {
  @IsString() newDeviceName: string;
  @IsString() newDevicePubKey: string;
}

class ApproveLinkDto {
  @IsString() token: string;
}

class RegisterEmailDto {
  @IsEmail() email: string;
  @IsString() @MinLength(10) password: string;
  @IsString() username: string;
  @IsString() displayName: string;
  @IsOptional() @IsString() phoneE164?: string;
  @IsOptional() @IsString() deviceName?: string;
  @IsOptional() @IsString() deviceType?: string;
  @IsOptional() @IsString() identityKeyPub?: string;
}

class ResetRequestDto {
  @IsEmail() email: string;
}

class ResetConfirmDto {
  @IsString() token: string;
  @IsString() @MinLength(10) newPassword: string;
}

@ApiTags('Authentication, MFA & Devices')
@Controller('auth')
export class AuthController {
  constructor(
    private readonly auth: AuthService,
    private readonly realtime: RealtimeGateway,
  ) {}

  @Post('register')
  register(@Body() dto: RegisterEmailDto) {
    return this.auth.registerWithEmail(dto);
  }

  @Post('otp/request')
  requestOtp(@Body() dto: RequestOtpDto) {
    return this.auth.requestOtp(dto.countryCode, dto.phone);
  }

  @Post('otp/verify')
  verifyOtp(@Body() dto: VerifyOtpDto) {
    return this.auth.verifyOtpAndAuth(dto);
  }

  @Post('login')
  login(@Body() dto: EmailLoginDto) {
    return this.auth.loginWithEmailPassword(dto.email, dto.password, dto.deviceName, dto.totpCode, dto.backupCode);
  }

  @ApiBearerAuth()
  @UseGuards(JwtAuthGuard)
  @Post('logout')
  logout(@CurrentUser() user: AuthUserPayload) {
    return this.auth.logoutSession(user.sub, user.sessionId);
  }

  @Post('password-reset/request')
  requestReset(@Body() dto: ResetRequestDto) {
    return this.auth.requestPasswordReset(dto.email);
  }

  @Post('password-reset/confirm')
  confirmReset(@Body() dto: ResetConfirmDto) {
    return this.auth.confirmPasswordReset(dto.token, dto.newPassword);
  }

  @Post('mfa/setup')
  setupMfa(@Body() dto: MfaSetupDto) {
    return this.auth.setupAdminMfa(dto.mfaSetupToken);
  }

  @Post('mfa/enable')
  enableMfa(@Body() dto: MfaEnableDto) {
    return this.auth.enableAdminMfa(dto.mfaSetupToken, dto.totpCode, dto.deviceName);
  }

  @Post('mfa/verify')
  verifyMfa(@Body() dto: MfaVerifyDto) {
    return this.auth.verifyAdminMfaChallenge(dto);
  }

  @Post('refresh')
  refresh(@Body() dto: RefreshDto) {
    return this.auth.refreshTokens(dto.refreshToken);
  }

  @Post('device-link/request')
  requestLink(@Body() dto: CreateLinkDto) {
    return this.auth.createDeviceLinkToken(dto.newDeviceName, dto.newDevicePubKey);
  }

  @ApiBearerAuth()
  @UseGuards(JwtAuthGuard)
  @Post('device-link/approve')
  approveLink(@CurrentUser() user: AuthUserPayload, @Body() dto: ApproveLinkDto) {
    return this.auth.approveDeviceLink(user.sub, dto.token);
  }

  @ApiBearerAuth()
  @UseGuards(JwtAuthGuard)
  @Get('devices')
  listDevices(@CurrentUser() user: AuthUserPayload) {
    return this.auth.listDevices(user.sub);
  }

  @ApiBearerAuth()
  @UseGuards(JwtAuthGuard)
  @Delete('devices/:deviceId')
  async revokeDevice(@CurrentUser() user: AuthUserPayload, @Param('deviceId') deviceId: string) {
    const res = await this.auth.revokeDevice(user.sub, deviceId);
    await this.realtime.forceDisconnectDevice(deviceId);
    return res;
  }

  @ApiBearerAuth()
  @UseGuards(JwtAuthGuard)
  @Get('export')
  exportData(@CurrentUser() user: AuthUserPayload) {
    return this.auth.exportUserData(user.sub);
  }

  @ApiBearerAuth()
  @UseGuards(JwtAuthGuard)
  @Delete('account')
  deleteAccount(@CurrentUser() user: AuthUserPayload) {
    return this.auth.deleteAccount(user.sub);
  }
}
