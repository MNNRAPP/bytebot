import {
  WebSocketGateway,
  WebSocketServer,
  OnGatewayConnection,
  OnGatewayDisconnect,
  OnGatewayInit,
} from '@nestjs/websockets';
import { Server, Socket } from 'socket.io';
import { Injectable, Logger } from '@nestjs/common';
import { ComputerAction } from '@bytebot/shared';
import {
  bearerToken,
  corsOriginCallback,
  isValidDesktopToken,
} from '../auth/desktop-auth';

@Injectable()
@WebSocketGateway({
  cors: {
    origin: corsOriginCallback,
    methods: ['GET', 'POST'],
  },
})
export class InputTrackingGateway
  implements OnGatewayInit, OnGatewayConnection, OnGatewayDisconnect
{
  private readonly logger = new Logger(InputTrackingGateway.name);

  @WebSocketServer()
  server: Server;

  afterInit(server: Server) {
    // Runs before a socket joins the namespace, so unauthenticated sockets
    // never receive broadcasts.
    server.use((socket, next) => {
      const presented =
        bearerToken(socket.handshake.headers) ??
        (socket.handshake.auth as { token?: unknown } | undefined)?.token;
      if (isValidDesktopToken(presented)) {
        return next();
      }
      next(new Error('Unauthorized'));
    });
  }

  handleConnection(client: Socket) {
    this.logger.log(`Client connected: ${client.id}`);
  }

  handleDisconnect(client: Socket) {
    this.logger.log(`Client disconnected: ${client.id}`);
  }

  emitAction(action: ComputerAction) {
    this.server.emit('action', action);
  }

  emitScreenshotAndAction(
    screenshot: { image: string },
    action: ComputerAction,
  ) {
    this.server.emit('screenshotAndAction', screenshot, action);
  }
}
