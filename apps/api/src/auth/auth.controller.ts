import { Body, Controller, Delete, Get, Param, Post, UseGuards } from '@nestjs/common';
import { ApiBearerAuth, ApiTags } from '@nestjs/swagger';
import { IsEmail, IsOptional, IsString, MinLength } from 'class-validator';
import { AuthService } from './auth.service';
import { CurrentUser, JwtAuthGuard, AuthUserPayload } from '../common/auth.guards';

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

@ApiTags('Authentication & Devices')
@Controller('auth')
export class AuthController {
  constructor(private readonly auth: AuthService) {}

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
    return this.auth.loginWithEmailPassword(dto.email, dto.password, dto.deviceName);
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
  revokeDevice(@CurrentUser() user: AuthUserPayload, @Param('deviceId') deviceId: string) {
    return this.auth.revokeDevice(user.sub, deviceId);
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
