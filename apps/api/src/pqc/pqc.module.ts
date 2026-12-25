import { Module } from '@nestjs/common';
import { PrismaService } from '../common/prisma.service';
import { PqcController } from './pqc.controller';
import { PqcService } from './pqc.service';

@Module({
  controllers: [PqcController],
  providers: [PrismaService, PqcService],
  exports: [PqcService],
})
export class PqcModule {}
