#!/usr/bin/env node
/**
 * Zero-Cost Verification Report Generator (Machine-Readable JSON + Human-Readable Markdown).
 *
 * Usage:
 *   node scripts/verification/generate-report.ts \
 *     [--ci-checks path/to/ci-checks.json] \
 *     [--device1 path/to/strata-physical-verify-report.json] \
 *     [--device2 path/to/device2-receiver-report.json] \
 *     [--adb-props path/to/adb-device-props.json] \
 *     [--out-json verification-artifacts/verification-report.json] \
 *     [--out-md verification-artifacts/verification-summary.md]
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  buildVerificationReport,
  renderHumanSummaryMarkdown,
  type AdbDeviceIdentity,
  type Device1SenderEvidence,
  type Device2ReceiverEvidence,
  type VerificationCheckRecord,
} from '../../src/verification/verificationSchema.ts';

function readJsonIfExists<T>(filePath?: string): T | null {
  if (!filePath || !fs.existsSync(filePath)) return null;
  return JSON.parse(fs.readFileSync(filePath, 'utf8')) as T;
}

function parseArgs(argv: string[]): { single: Record<string, string>; ciChecksPaths: string[] } {
  const single: Record<string, string> = {};
  const ciChecksPaths: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const key = argv[i];
    if (key.startsWith('--')) {
      const name = key.slice(2);
      const val = argv[i + 1];
      if (val && !val.startsWith('--')) {
        if (name === 'ci-checks') {
          for (const part of val.split(',').map((s) => s.trim()).filter(Boolean)) {
            ciChecksPaths.push(part);
          }
        } else {
          single[name] = val;
        }
        i += 1;
      } else {
        single[name] = 'true';
      }
    }
  }
  return { single, ciChecksPaths };
}

function main() {
  const { single: args, ciChecksPaths } = parseArgs(process.argv.slice(2));
  const automatedChecks: VerificationCheckRecord[] = [];
  for (const checkPath of ciChecksPaths) {
    const ciChecksRaw = readJsonIfExists<VerificationCheckRecord[] | { checks: VerificationCheckRecord[] }>(
      checkPath
    );
    if (Array.isArray(ciChecksRaw)) {
      automatedChecks.push(...ciChecksRaw);
    } else if (Array.isArray(ciChecksRaw?.checks)) {
      automatedChecks.push(...ciChecksRaw.checks);
    }
  }

  let device1 = readJsonIfExists<Device1SenderEvidence>(args['device1']);
  const adbProps = readJsonIfExists<Partial<AdbDeviceIdentity>>(args['adb-props']);
  if (device1 && adbProps) {
    device1 = {
      ...device1,
      device: {
        ...device1.device,
        ...adbProps,
      },
    };
  }

  const device2 = readJsonIfExists<Device2ReceiverEvidence>(args['device2']);

  const report = buildVerificationReport({
    automatedChecks,
    device1Evidence: device1,
    device2Evidence: device2,
  });

  const markdown = renderHumanSummaryMarkdown(report);
  const outJson = args['out-json'] || 'verification-artifacts/verification-report.json';
  const outMd = args['out-md'] || 'verification-artifacts/verification-summary.md';

  fs.mkdirSync(path.dirname(outJson), { recursive: true });
  fs.mkdirSync(path.dirname(outMd), { recursive: true });
  fs.writeFileSync(outJson, JSON.stringify(report, null, 2) + '\n', 'utf8');
  fs.writeFileSync(outMd, markdown, 'utf8');

  console.log(`Generated JSON report: ${outJson}`);
  console.log(`Generated Markdown summary: ${outMd}`);
  console.log(`Physical Verification Status: ${report.physicalVerificationStatus}`);
}

main();
