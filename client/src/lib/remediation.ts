import type { VulnerabilityDto } from '@shielddeck/shared';

export interface RemediationSuggestion {
  label: string;
  command: string;
  note: string;
}

function primaryFixedVersion(fixedVersion: string | null): string | null {
  if (!fixedVersion) return null;
  const first = fixedVersion
    .split(',')
    .map((s) => s.trim())
    .find(Boolean);
  return first ?? null;
}

export function buildRemediationCommand(
  vuln: VulnerabilityDto,
): RemediationSuggestion {
  const fixed = primaryFixedVersion(vuln.fixedVersion);

  if (vuln.layer === 'os') {
    const isAlpine =
      vuln.serverOsId === 'alpine' ||
      vuln.targetMetadata.packageManager === 'apk' ||
      vuln.targetIdentifier.startsWith('apk:');

    if (isAlpine) {
      return {
        label: 'Alpine APK Upgrade',
        command: `sudo apk update && sudo apk upgrade ${vuln.pkgName}`,
        note: fixed
          ? `Upgrades ${vuln.pkgName} to patched release ${fixed} or newer.`
          : `Refreshes Alpine package index and upgrades ${vuln.pkgName} if a patch is available.`,
      };
    }

    const isRpm =
      vuln.targetMetadata.packageManager === 'rpm' ||
      vuln.targetIdentifier.startsWith('rpm:') ||
      ['rhel', 'centos', 'rocky', 'almalinux', 'fedora'].includes(
        vuln.serverOsId ?? '',
      );

    if (isRpm) {
      return {
        label: 'RHEL / Rocky / Fedora DNF Upgrade',
        command: `sudo dnf upgrade -y ${vuln.pkgName}`,
        note: fixed
          ? `Upgrades ${vuln.pkgName} to patched release ${fixed} or newer.`
          : `Checks configured DNF repositories for an updated ${vuln.pkgName} package.`,
      };
    }

    return {
      label: 'Ubuntu / Debian APT Upgrade',
      command: `sudo apt update && sudo apt install --only-upgrade -y ${vuln.pkgName}`,
      note: fixed
        ? `Installs security update ${fixed} for ${vuln.pkgName} without upgrading unrelated packages.`
        : `Checks configured security repositories for an updated ${vuln.pkgName} package.`,
    };
  }

  if (vuln.layer === 'nodejs') {
    const lockfile = vuln.targetMetadata.lockfile ?? 'package-lock.json';
    const pkgSpec = fixed ? `${vuln.pkgName}@${fixed}` : `${vuln.pkgName}@latest`;
    const projectDir = vuln.targetIdentifier || '.';

    if (lockfile === 'pnpm-lock.yaml') {
      return {
        label: 'pnpm Dependency Update',
        command: `cd ${projectDir} && pnpm up ${pkgSpec}`,
        note: 'Updates the affected dependency and refreshes pnpm-lock.yaml.',
      };
    }
    if (lockfile === 'yarn.lock') {
      return {
        label: 'Yarn Dependency Update',
        command: `cd ${projectDir} && yarn upgrade ${pkgSpec}`,
        note: 'Upgrades the dependency and regenerates yarn.lock.',
      };
    }
    return {
      label: 'npm Dependency Update',
      command: `cd ${projectDir} && npm install ${pkgSpec}`,
      note: fixed
        ? `Updates ${vuln.pkgName} to ${fixed} and updates package-lock.json.`
        : `Updates ${vuln.pkgName} to the latest compatible release.`,
    };
  }

  // Docker layer
  const imageRef = vuln.targetIdentifier || vuln.targetMetadata.image || '<image>';
  return {
    label: 'Docker Image Refresh',
    command: `docker pull ${imageRef} && docker compose pull && docker compose up -d`,
    note: fixed
      ? `Pulls the latest rebuilt image containing ${vuln.pkgName} ${fixed} and recreates running containers.`
      : `Pulls the latest base image and restarts services via Docker Compose.`,
  };
}
