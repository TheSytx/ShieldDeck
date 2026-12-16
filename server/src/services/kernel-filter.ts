import fs from 'node:fs';
import type { TrivyParsedFinding } from './trivy-runner.js';

export interface ParsedKernelRelease {
  release: string;
  abi: string;
  flavor: string | null;
}

/**
 * Parse a Linux kernel release string such as:
 * - "7.0.0-1020-oracle" -> { release: "7.0.0-1020-oracle", abi: "7.0.0-1020", flavor: "oracle" }
 * - "6.8.0-49-generic"  -> { release: "6.8.0-49-generic",  abi: "6.8.0-49",   flavor: "generic" }
 * - "6.1.0-28-amd64"    -> { release: "6.1.0-28-amd64",    abi: "6.1.0-28",   flavor: "amd64" }
 * - "6.8.0-49"          -> { release: "6.8.0-49",          abi: "6.8.0-49",   flavor: null }
 */
export function parseKernelRelease(raw: string): ParsedKernelRelease | null {
  const cleaned = raw.trim();
  if (!cleaned) return null;
  const match = cleaned.match(/^(\d+\.\d+\.\d+-\d+)(?:-([a-z0-9._+-]+))?$/i);
  if (!match) return null;
  return {
    release: cleaned,
    abi: match[1],
    flavor: match[2] ? match[2].toLowerCase() : null,
  };
}

/**
 * Match Debian/Ubuntu versioned Linux kernel packages, including:
 * - linux-image-7.0.0-1013-oracle
 * - linux-image-unsigned-6.8.0-45-generic
 * - linux-modules-7.0.0-1013-oracle
 * - linux-modules-extra-6.8.0-45-generic
 * - linux-headers-7.0.0-1013-oracle
 * - linux-headers-7.0.0-1013
 * - linux-tools-7.0.0-1013-oracle
 * - linux-cloud-tools-6.8.0-45-azure
 * - linux-buildinfo-6.8.0-45-generic
 * - linux-oracle-7.0-headers-7.0.0-1013
 * - linux-oracle-7.0-tools-7.0.0-1013
 * - linux-hwe-6.8-headers-6.8.0-45
 *
 * Non-versioned packages (linux-libc-dev, linux-firmware, linux-tools-common,
 * linux-base, linux-generic) return null and are never excluded.
 */
export function extractPackageKernelInfo(
  pkgName: string,
): ParsedKernelRelease | null {
  const name = pkgName.trim().toLowerCase();
  if (!name.startsWith('linux-')) return null;

  // Pattern 1: linux-(image|modules|headers|tools|cloud-tools|buildinfo|objects|signatures)-...-<ABI>[-<flavor>]
  const directMatch = name.match(
    /^linux-(?:image|modules(?:-extra|-iwlwifi|-ipu6|-ivsc)?|headers|tools|cloud-tools|buildinfo|objects(?:-[a-z0-9._-]+)?|signatures(?:-[a-z0-9._-]+)?)-(?:unsigned-)?(\d+\.\d+\.\d+-\d+(?:-[a-z0-9._-]+)?)$/,
  );
  if (directMatch) {
    return parseKernelRelease(directMatch[1]);
  }

  // Pattern 2: Ubuntu derivative packages like linux-oracle-7.0-headers-7.0.0-1013 or linux-hwe-6.8-tools-6.8.0-45
  const derivativeMatch = name.match(
    /^linux-([a-z0-9]+)(?:-[0-9.]+)?-(?:headers|tools|cloud-tools|lib-rust)-(\d+\.\d+\.\d+-\d+(?:-[a-z0-9._-]+)?)$/,
  );
  if (derivativeMatch) {
    const parsed = parseKernelRelease(derivativeMatch[2]);
    if (!parsed) return null;
    if (!parsed.flavor) {
      const candidateFlavor = derivativeMatch[1];
      // Avoid treating "hwe" as the uname -r flavor (uname -r uses generic/lowlatency)
      if (candidateFlavor !== 'hwe') {
        return {
          release: `${parsed.abi}-${candidateFlavor}`,
          abi: parsed.abi,
          flavor: candidateFlavor,
        };
      }
    }
    return parsed;
  }

  return null;
}

export function isInactiveKernelPackage(
  pkgName: string,
  activeKernel: string,
): { inactive: boolean; kernelLabel: string | null } {
  const active = parseKernelRelease(activeKernel);
  if (!active) {
    return { inactive: false, kernelLabel: null };
  }

  const pkgKernel = extractPackageKernelInfo(pkgName);
  if (!pkgKernel) {
    return { inactive: false, kernelLabel: null };
  }

  // Exact full release match (e.g. 7.0.0-1020-oracle === 7.0.0-1020-oracle)
  if (pkgKernel.release.toLowerCase() === active.release.toLowerCase()) {
    return { inactive: false, kernelLabel: null };
  }

  // Flavor-neutral headers/tools (e.g. linux-headers-7.0.0-1020) matching active ABI
  if (!pkgKernel.flavor && pkgKernel.abi === active.abi) {
    return { inactive: false, kernelLabel: null };
  }

  return {
    inactive: true,
    kernelLabel: pkgKernel.release,
  };
}

/**
 * Collapse redundant ABI-only labels (e.g. "7.0.0-1013") when a flavored
 * release with the same ABI (e.g. "7.0.0-1013-oracle") is also present.
 */
export function mergeUnusedKernelLists(...lists: string[][]): string[] {
  const all = new Set<string>();
  for (const list of lists) {
    for (const item of list) {
      const cleaned = item.trim();
      if (cleaned) all.add(cleaned);
    }
  }

  const flavoredAbis = new Set<string>();
  for (const rel of all) {
    const parsed = parseKernelRelease(rel);
    if (parsed?.flavor) {
      flavoredAbis.add(parsed.abi);
    }
  }

  const deduped: string[] = [];
  for (const rel of all) {
    const parsed = parseKernelRelease(rel);
    if (parsed && !parsed.flavor && flavoredAbis.has(parsed.abi)) {
      continue;
    }
    deduped.push(rel);
  }

  return deduped.sort((a, b) => a.localeCompare(b));
}

/**
 * Parse a staged Debian/Ubuntu /var/lib/dpkg/status file to detect installed
 * old kernel versions that do not match the running kernel (`uname -r`).
 */
export function detectUnusedKernelsFromDpkgStatus(
  dpkgStatusPath: string,
  activeKernel: string,
): string[] {
  if (!activeKernel || !fs.existsSync(dpkgStatusPath)) {
    return [];
  }

  try {
    const raw = fs.readFileSync(dpkgStatusPath, 'utf8');
    const stanzas = raw.split(/\r?\n\r?\n/);
    const unused: string[] = [];

    for (const stanza of stanzas) {
      let pkgName: string | null = null;
      let isInstalled = false;

      for (const line of stanza.split(/\r?\n/)) {
        if (line.startsWith('Package:')) {
          pkgName = line.slice(8).trim();
        } else if (line.startsWith('Status:')) {
          const statusVal = line.slice(7).toLowerCase();
          isInstalled =
            statusVal.includes('installed') &&
            !statusVal.includes('deinstall') &&
            !statusVal.includes('config-files');
        }
      }

      if (!pkgName || !isInstalled) continue;
      const check = isInactiveKernelPackage(pkgName, activeKernel);
      if (check.inactive && check.kernelLabel) {
        unused.push(check.kernelLabel);
      }
    }

    return mergeUnusedKernelLists(unused);
  } catch {
    return [];
  }
}

export function filterFindingsByActiveKernel(
  findings: TrivyParsedFinding[],
  activeKernel: string | null,
): {
  kept: TrivyParsedFinding[];
  excludedCount: number;
  unusedKernels: string[];
} {
  if (!activeKernel) {
    return { kept: findings, excludedCount: 0, unusedKernels: [] };
  }

  const kept: TrivyParsedFinding[] = [];
  const unusedLabels: string[] = [];
  let excludedCount = 0;

  for (const finding of findings) {
    const check = isInactiveKernelPackage(finding.pkgName, activeKernel);
    if (check.inactive) {
      excludedCount += 1;
      if (check.kernelLabel) {
        unusedLabels.push(check.kernelLabel);
      }
      continue;
    }
    kept.push(finding);
  }

  return {
    kept,
    excludedCount,
    unusedKernels: mergeUnusedKernelLists(unusedLabels),
  };
}
