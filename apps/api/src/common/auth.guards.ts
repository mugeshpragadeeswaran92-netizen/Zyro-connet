import {
  CanActivate,
  ExecutionContext,
  ForbiddenException,
  Injectable,
  SetMetadata,
  UnauthorizedException,
  createParamDecorator,
} from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { Reflector } from '@nestjs/core';
import { AdminRole } from '@prisma/client';
import { PrismaService } from './prisma.service';
import { getJwtAccessSecret } from './config';

export interface AuthUserPayload {
  sub: string;
  username: string;
  role: AdminRole;
  deviceId: string;
  sessionId: string;
  mfaVerified?: boolean;
  tokenType?: 'access' | 'mfa_challenge' | 'mfa_setup';
}

export const ROLES_KEY = 'roles';
export const Roles = (...roles: AdminRole[]) => SetMetadata(ROLES_KEY, roles);

export const REQUIRE_MFA_KEY = 'requireMfa';
export const RequireMfa = () => SetMetadata(REQUIRE_MFA_KEY, true);

export const CurrentUser = createParamDecorator(
  (_data: unknown, ctx: ExecutionContext): AuthUserPayload => {
    const req = ctx.switchToHttp().getRequest();
    return req.user;
  },
);

@Injectable()
export class JwtAuthGuard implements CanActivate {
  constructor(
    private readonly jwtService: JwtService,
    private readonly prisma: PrismaService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest();
    const authHeader: string | undefined = req.headers?.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      throw new UnauthorizedException('Missing Bearer token');
    }
    const token = authHeader.slice(7);
    let payload: AuthUserPayload;
    try {
      payload = await this.jwtService.verifyAsync<AuthUserPayload>(token, {
        secret: getJwtAccessSecret(),
      });
    } catch {
      throw new UnauthorizedException('Invalid or expired access token');
    }

    // Reject MFA challenge/setup tokens from being used as normal API access tokens
    if (payload.tokenType && payload.tokenType !== 'access') {
      throw new UnauthorizedException('This token cannot be used for API access. Complete MFA verification first.');
    }

    // Enforce live device/session revocation and account suspension on every request
    const session = await this.prisma.session.findUnique({
      where: { id: payload.sessionId },
      select: {
        revokedAt: true,
        expiresAt: true,
        device: { select: { id: true, isRevoked: true } },
        user: { select: { id: true, role: true, isSuspended: true, deletedAt: true } },
      },
    });

    if (
      !session ||
      session.revokedAt ||
      new Date() > session.expiresAt ||
      !session.device ||
      session.device.isRevoked ||
      !session.user ||
      session.user.isSuspended ||
      session.user.deletedAt
    ) {
      throw new UnauthorizedException('Session or device has been revoked.');
    }

    // Always attach authoritative role from DB so privilege downgrades take effect immediately
    req.user = {
      ...payload,
      role: session.user.role,
    };
    return true;
  }
}

@Injectable()
export class RolesGuard implements CanActivate {
  constructor(private readonly reflector: Reflector) {}

  canActivate(context: ExecutionContext): boolean {
    const required = this.reflector.getAllAndOverride<AdminRole[]>(ROLES_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);
    const requireMfa = this.reflector.getAllAndOverride<boolean>(REQUIRE_MFA_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);

    const req = context.switchToHttp().getRequest();
    const user: AuthUserPayload | undefined = req.user;

    if (required && required.length > 0) {
      if (!user || !required.includes(user.role)) {
        throw new ForbiddenException('Insufficient administrative permissions');
      }
    }

    // Enforce MFA on all administrative roles when RequireMfa or Roles restricts to admin endpoints
    if (requireMfa && user && user.role !== AdminRole.USER && !user.mfaVerified) {
      throw new ForbiddenException('Administrator MFA verification is required.');
    }

    return true;
  }
}
