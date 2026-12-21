import { WebSocketServer } from "ws";

export class UserWebSocketHub {
  constructor() {
    /** @type {Map<string, Set<import('ws').WebSocket>>} */
    this.userSockets = new Map();
    this.wss = new WebSocketServer({ noServer: true });
  }

  attachToHttpServer(httpServer, authenticateRequest) {
    httpServer.on("upgrade", async (req, socket, head) => {
      try {
        const url = new URL(req.url || "/", "http://localhost");
        if (url.pathname !== "/ws/dashboard") {
          socket.destroy();
          return;
        }
        const user = await authenticateRequest(req, url);
        if (!user) {
          socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
          socket.destroy();
          return;
        }
        this.wss.handleUpgrade(req, socket, head, (ws) => {
          this.register(user.id, ws);
        });
      } catch {
        socket.destroy();
      }
    });
  }

  register(userId, ws) {
    const key = String(userId);
    if (!this.userSockets.has(key)) {
      this.userSockets.set(key, new Set());
    }
    this.userSockets.get(key).add(ws);

    ws.on("message", (data) => {
      const text = data.toString();
      if (text === "ping") {
        ws.send("pong");
      }
    });

    ws.on("close", () => {
      const set = this.userSockets.get(key);
      if (set) {
        set.delete(ws);
        if (set.size === 0) this.userSockets.delete(key);
      }
    });
  }

  publishToUser(userId, eventType, payload) {
    const key = String(userId);
    const sockets = this.userSockets.get(key);
    if (!sockets || sockets.size === 0) return 0;

    const message = JSON.stringify({
      type: eventType,
      timestamp: Date.now() / 1000,
      payload,
    });

    let delivered = 0;
    for (const ws of [...sockets]) {
      if (ws.readyState === 1) {
        ws.send(message);
        delivered += 1;
      } else {
        sockets.delete(ws);
      }
    }
    return delivered;
  }
}
