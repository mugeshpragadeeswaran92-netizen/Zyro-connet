import { Module } from '@nestjs/common';
import { PrismaService } from '../common/prisma.service';
import { DriveController } from './drive.controller';
import { DriveService } from './drive.service';
import { GoogleDriveProvider } from './drive-provider';

@Module({
  controllers: [DriveController],
  providers: [PrismaService, GoogleDriveProvider, DriveService],
  exports: [DriveService],
})
export class DriveModule {}
