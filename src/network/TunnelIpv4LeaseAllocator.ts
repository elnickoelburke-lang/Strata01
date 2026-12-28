import crypto from 'node:crypto';

export interface TunnelIpv4Lease {
  tunnelIpv4: string;
  gatewayIpv4: string;
  prefixLength: number;
  mtu: number;
  leaseId: string;
}

function ipv4ToNumber(value: string): number {
  const parts = value.split('.');
  if (parts.length !== 4) throw new Error('Invalid IPv4 address');
  let result = 0;
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) throw new Error('Invalid IPv4 address');
    const octet = Number(part);
    if (octet > 255) throw new Error('Invalid IPv4 address');
    result = (result * 256 + octet) >>> 0;
  }
  return result >>> 0;
}

function numberToIpv4(value: number): string {
  return [value >>> 24, (value >>> 16) & 255, (value >>> 8) & 255, value & 255].join('.');
}

function parsePool(cidr: string): { first: number; last: number; gateway: number; prefixLength: number } {
  const match = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(cidr);
  if (!match) throw new Error('STRATA_TUNNEL_POOL_CIDR must be an IPv4 CIDR');
  const address = ipv4ToNumber(match[1]);
  const prefixLength = Number(match[2]);
  if (prefixLength < 16 || prefixLength > 30) throw new Error('Tunnel pool prefix must be between /16 and /30');
  const mask = (0xffffffff << (32 - prefixLength)) >>> 0;
  const network = (address & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  if (address !== network) throw new Error('Tunnel pool CIDR must use its network address');
  const gateway = network + 1;
  return { first: network + 2, last: broadcast - 1, gateway, prefixLength };
}

export class TunnelIpv4LeaseAllocator {
  private readonly pool: ReturnType<typeof parsePool>;
  private readonly leasesByCid = new Map<string, TunnelIpv4Lease>();
  private readonly cidsByAddress = new Map<string, string>();
  private readonly mtu: number;
  private readonly firstHostOffset: number;

  constructor(cidr = '10.88.0.0/24', mtu = 1380, firstHostOffset = 10) {
    this.pool = parsePool(cidr);
    this.mtu = mtu;
    this.firstHostOffset = firstHostOffset;
    if (!Number.isInteger(mtu) || mtu < 576 || mtu > 9000) throw new Error('Invalid tunnel MTU');
    if (!Number.isInteger(firstHostOffset) || firstHostOffset < 2 || this.pool.first - 2 + firstHostOffset > this.pool.last) {
      throw new Error('Tunnel pool has no usable client addresses after reserved infrastructure addresses');
    }
  }

  allocate(cid: string): TunnelIpv4Lease {
    const existing = this.leasesByCid.get(cid);
    if (existing) return { ...existing };
    for (let candidate = this.pool.first - 2 + this.firstHostOffset; candidate <= this.pool.last; candidate += 1) {
      const address = numberToIpv4(candidate);
      if (candidate === this.pool.gateway || this.cidsByAddress.has(address)) continue;
      const lease: TunnelIpv4Lease = {
        tunnelIpv4: address,
        gatewayIpv4: numberToIpv4(this.pool.gateway),
        prefixLength: 32,
        mtu: this.mtu,
        leaseId: crypto.randomUUID(),
      };
      this.leasesByCid.set(cid, lease);
      this.cidsByAddress.set(address, cid);
      return { ...lease };
    }
    throw new Error('Tunnel IPv4 address pool exhausted');
  }

  getByCid(cid: string): TunnelIpv4Lease | null {
    const lease = this.leasesByCid.get(cid);
    return lease ? { ...lease } : null;
  }

  getCidForAddress(address: string): string | null {
    return this.cidsByAddress.get(address) ?? null;
  }

  release(cid: string): boolean {
    const lease = this.leasesByCid.get(cid);
    if (!lease) return false;
    this.leasesByCid.delete(cid);
    this.cidsByAddress.delete(lease.tunnelIpv4);
    return true;
  }

  get size(): number {
    return this.leasesByCid.size;
  }
}

/** Validate an IPv4 tunnel packet and bind its source to the session's leased address. */
export function isValidTunnelIpv4Packet(packet: Uint8Array, expectedSourceIpv4: string): boolean {
  let expectedSource: number;
  try {
    expectedSource = ipv4ToNumber(expectedSourceIpv4);
  } catch {
    return false;
  }
  if (packet.byteLength < 20 || (packet[0] >>> 4) !== 4) return false;
  const headerLength = (packet[0] & 0x0f) * 4;
  if (headerLength < 20 || headerLength > packet.byteLength) return false;
  const totalLength = (packet[2] << 8) | packet[3];
  if (totalLength !== packet.byteLength || totalLength < headerLength) return false;
  const fragmentField = (packet[6] << 8) | packet[7];
  // Fragment reassembly is not implemented; reject MF and non-zero fragment offsets.
  if ((fragmentField & 0x3fff) !== 0) return false;
  const source = ((packet[12] * 0x1000000) + (packet[13] << 16) + (packet[14] << 8) + packet[15]) >>> 0;
  return source === expectedSource;
}
