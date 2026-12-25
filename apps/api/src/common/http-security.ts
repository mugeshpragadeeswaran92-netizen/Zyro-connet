import { ArgumentsHost, Catch, ExceptionFilter, HttpException, HttpStatus, Logger } from '@nestjs/common';
import { Request, Response } from 'express';
import { isProduction } from './config';

@Catch()
export class GlobalExceptionFilter implements ExceptionFilter {
  private readonly logger = new Logger('HttpException');

  catch(exception: unknown, host: ArgumentsHost) {
    const ctx = host.switchToHttp();
    const res = ctx.getResponse<Response>();
    const req = ctx.getRequest<Request>();

    let status = HttpStatus.INTERNAL_SERVER_ERROR;
    let message: string | string[] = 'Internal server error';

    if (exception instanceof HttpException) {
      status = exception.getStatus();
      const resp = exception.getResponse();
      if (typeof resp === 'string') message = resp;
      else if (resp && typeof resp === 'object' && 'message' in resp) {
        message = (resp as any).message;
      }
    } else if (exception instanceof Error && !isProduction()) {
      message = exception.message;
    }

    // Structured JSON observability log (never log request body/tokens/secrets)
    this.logger.log(
      JSON.stringify({
        ts: new Date().toISOString(),
        level: status >= 500 ? 'error' : 'warn',
        method: req.method,
        path: req.url?.split('?')[0],
        status,
        error: exception instanceof Error ? exception.name : 'UnknownError',
      }),
    );

    res.status(status).json({
      statusCode: status,
      message,
      timestamp: new Date().toISOString(),
      path: req.url?.split('?')[0],
    });
  }
}
