import { Body, Controller, Delete, ForbiddenException, Get, Param, Post, Req, Res, UseGuards } from '@nestjs/common';
import { ApiBearerAuth, ApiTags } from '@nestjs/swagger';
import { IsEmail, IsOptional, IsString, MinLength } from 'class-validator';
import type { Request, Response } from 'express';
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
  @IsOptional() @IsString() refreshToken?: string;
}

class CreateLinkDto {
  @IsString() newDeviceName: string;
  @IsString() newDevicePubKey: string;
  @IsOptional() @IsString() newDeviceType?: string;
  @IsOptional() @IsString() newDevicePqcPubJson?: string;
}

class ApproveLinkDto {
  @IsString() token: string;
}

class CompleteLinkDto {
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

  private setSessionCookies(res: Response, req: Request, result: any) {
    if (!result?.refreshToken) return result;
    const isSecure = process.env.NODE_ENV === 'production' || req.secure;
    res.cookie('zyro_rt', result.refreshToken, {
      httpOnly: true,
      sameSite: 'lax',
      secure: Boolean(isSecure),
      path: '/',
      maxAge: 30 * 24 * 60 * 60 * 1000,
    });
    if (result.csrfToken) {
      res.cookie('zyro_csrf', result.csrfToken, {
        httpOnly: false,
        sameSite: 'lax',
        secure: Boolean(isSecure),
        path: '/',
        maxAge: 30 * 24 * 60 * 60 * 1000,
      });
    }
    return result;
  }

  @Post('register')
  async register(@Body() dto: RegisterEmailDto, @Req() req: Request, @Res({ passthrough: true }) res: Response) {
    const out = await this.auth.registerWithEmail(dto);
    return this.setSessionCookies(res, req, out);
  }

  @Post('otp/request')
  requestOtp(@Body() dto: RequestOtpDto) {
    return this.auth.requestOtp(dto.countryCode, dto.phone);
  }

  @Post('otp/verify')
  async verifyOtp(@Body() dto: VerifyOtpDto, @Req() req: Request, @Res({ passthrough: true }) res: Response) {
    const out = await this.auth.verifyOtpAndAuth(dto);
    return this.setSessionCookies(res, req, out);
  }

  @Post('login')
  async login(@Body() dto: EmailLoginDto, @Req() req: Request, @Res({ passthrough: true }) res: Response) {
    const out = await this.auth.loginWithEmailPassword(dto.email, dto.password, dto.deviceName, dto.totpCode, dto.backupCode);
    return this.setSessionCookies(res, req, out);
  }

  @ApiBearerAuth()
  @UseGuards(JwtAuthGuard)
  @Post('logout')
  async logout(@CurrentUser() user: AuthUserPayload, @Req() req: Request, @Res({ passthrough: true }) res: Response) {
    if (req.cookies?.zyro_rt) {
      const hdrCsrf = req.headers['x-zyro-csrf'];
      const cookieCsrf = req.cookies?.zyro_csrf;
      if (!hdrCsrf || !cookieCsrf || hdrCsrf !== cookieCsrf) {
        throw new ForbiddenException('CSRF validation failed on cookie logout.');
      }
    }
    res.clearCookie('zyro_rt', { path: '/' });
    res.clearCookie('zyro_csrf', { path: '/' });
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
  async enableMfa(@Body() dto: MfaEnableDto, @Req() req: Request, @Res({ passthrough: true }) res: Response) {
    const out = await this.auth.enableAdminMfa(dto.mfaSetupToken, dto.totpCode, dto.deviceName);
    return this.setSessionCookies(res, req, out);
  }

  @Post('mfa/verify')
  async verifyMfa(@Body() dto: MfaVerifyDto, @Req() req: Request, @Res({ passthrough: true }) res: Response) {
    const out = await this.auth.verifyAdminMfaChallenge(dto);
    return this.setSessionCookies(res, req, out);
  }

  @Post('refresh')
  async refresh(@Body() dto: RefreshDto, @Req() req: Request, @Res({ passthrough: true }) res: Response) {
    const cookieRt = req.cookies?.zyro_rt;
    const rawToken = dto.refreshToken || cookieRt;
    let csrfToken: string | undefined;
    if (!dto.refreshToken && cookieRt) {
      const hdrCsrf = typeof req.headers['x-zyro-csrf'] === 'string' ? req.headers['x-zyro-csrf'] : '';
      const cookieCsrf = req.cookies?.zyro_csrf || '';
      if (!hdrCsrf || !cookieCsrf || hdrCsrf !== cookieCsrf) {
        throw new ForbiddenException('Missing or mismatched x-zyro-csrf header for cookie-based refresh.');
      }
      csrfToken = hdrCsrf;
    }
    const out = await this.auth.refreshTokens(rawToken, csrfToken);
    return this.setSessionCookies(res, req, out);
  }

  @Post('device-link/request')
  requestLink(@Body() dto: CreateLinkDto) {
    return this.auth.createDeviceLinkToken(dto.newDeviceName, dto.newDevicePubKey, dto.newDeviceType, dto.newDevicePqcPubJson);
  }

  @ApiBearerAuth()
  @UseGuards(JwtAuthGuard)
  @Post('device-link/approve')
  approveLink(@CurrentUser() user: AuthUserPayload, @Body() dto: ApproveLinkDto) {
    return this.auth.approveDeviceLink(user.sub, dto.token);
  }

  @Post('device-link/complete')
  async completeLink(@Body() dto: CompleteLinkDto, @Req() req: Request, @Res({ passthrough: true }) res: Response) {
    const out = await this.auth.completeDeviceLink(dto.token);
    return this.setSessionCookies(res, req, out);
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
