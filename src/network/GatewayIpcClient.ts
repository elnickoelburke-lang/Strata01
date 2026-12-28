import net from 'node:net';

const VERSION = 1;
const REGISTER = 1;
const PACKET = 2;
const RETURN_PACKET = 4;
const HEADER_LENGTH = 26;
const MAX_FRAME_LENGTH = 9026;
const MAX_QUEUED_BYTES = 2 * 1024 * 1024;

export type GatewayReturnHandler = (cid: string, destinationIpv4: string, packet: Uint8Array) => void;

function ipv4Bytes(value: string): Buffer | null {
  const parts = value.split('.');
  if (parts.length !== 4) return null;
  const numbers = parts.map((part) => Number(part));
  if (numbers.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return null;
  return Buffer.from(numbers);
}

function encodeFrame(kind: number, cid: string, address: string, packet: Uint8Array = new Uint8Array()): Buffer | null {
  if (!/^[0-9a-f]{16}$/i.test(cid)) return null;
  const ip = ipv4Bytes(address);
  if (!ip || packet.byteLength > 9000) return null;
  const body = Buffer.alloc(HEADER_LENGTH + packet.byteLength);
  body[0] = VERSION;
  body[1] = kind;
  Buffer.from(cid, 'ascii').copy(body, 2);
  ip.copy(body, 18);
  body.writeUInt32BE(packet.byteLength, 22);
  Buffer.from(packet).copy(body, HEADER_LENGTH);
  const frame = Buffer.alloc(4 + body.length);
  frame.writeUInt32BE(body.length, 0);
  body.copy(frame, 4);
  return frame;
}

/** Bounded, reconnecting client for the privileged Linux TUN gateway sidecar. */
export class GatewayIpcClient {
  private socket: net.Socket | null = null;
  private buffer = Buffer.alloc(0);
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private closed = false;
  private queueDrops = 0;
  private readonly registeredLeases = new Set<string>();
  private readonly socketPath: string;
  private readonly onReturnPacket: GatewayReturnHandler;

  constructor(socketPath: string, onReturnPacket: GatewayReturnHandler) {
    this.socketPath = socketPath;
    this.onReturnPacket = onReturnPacket;
  }

  get droppedPackets(): number {
    return this.queueDrops;
  }

  get isConnected(): boolean {
    return this.socket !== null && !this.socket.connecting && !this.socket.destroyed;
  }

  connect(): void {
    if (this.closed || this.socket) return;
    const socket = net.createConnection(this.socketPath);
    this.socket = socket;
    socket.on('connect', () => {
      this.buffer = Buffer.alloc(0);
      this.registeredLeases.clear();
    });
    socket.on('data', (chunk: Buffer) => this.consume(chunk));
    socket.on('error', () => {
      socket.destroy();
    });
    socket.on('close', () => {
      if (this.socket === socket) this.socket = null;
      this.buffer = Buffer.alloc(0);
      this.registeredLeases.clear();
      if (!this.closed && !this.reconnectTimer) {
        this.reconnectTimer = setTimeout(() => {
          this.reconnectTimer = null;
          this.connect();
        }, 1000);
        this.reconnectTimer.unref?.();
      }
    });
  }

  sendPacket(cid: string, sourceIpv4: string, packet: Uint8Array): boolean {
    const socket = this.socket;
    if (!socket || !socket.writable || !socket.connecting && socket.destroyed) return false;
    const leaseKey = `${cid.toLowerCase()}:${sourceIpv4}`;
    const register = this.registeredLeases.has(leaseKey) ? null : encodeFrame(REGISTER, cid, sourceIpv4);
    const payload = encodeFrame(PACKET, cid, sourceIpv4, packet);
    if (!payload || (!register && !this.registeredLeases.has(leaseKey))) return false;
    try {
      const frame = register ? Buffer.concat([register, payload]) : payload;
      if (socket.writableLength + frame.length > MAX_QUEUED_BYTES) {
        this.queueDrops += 1;
        return false;
      }
      socket.write(frame);
      if (register) this.registeredLeases.add(leaseKey);
      return true;
    } catch {
      return false;
    }
  }

  close(): void {
    this.closed = true;
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectTimer = null;
    this.socket?.destroy();
    this.socket = null;
    this.buffer = Buffer.alloc(0);
  }

  private consume(chunk: Buffer): void {
    if (this.buffer.length + chunk.length > MAX_FRAME_LENGTH * 2) {
      this.socket?.destroy();
      return;
    }
    this.buffer = Buffer.concat([this.buffer, chunk]);
    while (this.buffer.length >= 4) {
      const length = this.buffer.readUInt32BE(0);
      if (length < HEADER_LENGTH || length > MAX_FRAME_LENGTH) {
        this.socket?.destroy();
        return;
      }
      if (this.buffer.length < 4 + length) return;
      const body = this.buffer.subarray(4, 4 + length);
      this.buffer = this.buffer.subarray(4 + length);
      if (body[0] !== VERSION || body[1] !== RETURN_PACKET) continue;
      const cid = body.subarray(2, 18).toString('ascii').toLowerCase();
      if (!/^[0-9a-f]{16}$/.test(cid)) continue;
      const destinationIpv4 = Array.from(body.subarray(18, 22)).join('.');
      const packetLength = body.readUInt32BE(22);
      if (packetLength !== body.length - HEADER_LENGTH || packetLength < 20 || packetLength > 9000) continue;
      const packet = body.subarray(HEADER_LENGTH);
      if (packet[0] >> 4 !== 4 || packet.readUInt16BE(2) !== packet.length) continue;
      const packetDestination = Array.from(packet.subarray(16, 20)).join('.');
      if (packetDestination !== destinationIpv4) continue;
      this.onReturnPacket(cid, destinationIpv4, new Uint8Array(packet));
    }
  }
}
