import type { VulnerabilityDto } from '@shielddeck/shared';

export interface RemediationSuggestion {
  label: string;
  command: string;
  note: string;
  rebootNotice?: string;
  imageUpdateStatus?: 'available' | 'up-to-date' | null;
}

function primaryFixedVersion(fixedVersion: string | null): string | null {
  if (!fixedVersion) return null;
  const first = fixedVersion
    .split(',')
    .map((s) => s.trim())
    .find(Boolean);
  return first ?? null;
}

function isVersionedKernelPackage(pkgName: string): boolean {
  const lower = pkgName.trim().toLowerCase();
  if (!lower.startsWith('linux-')) return false;
  return (
    /^linux-(?:image|modules(?:-extra|-iwlwifi|-ipu6|-ivsc)?|headers|tools|cloud-tools|buildinfo|objects|signatures)-(?:unsigned-)?\d+\.\d+\.\d+-\d+/.test(
      lower,
    ) ||
    /^linux-[a-z0-9]+(?:-[0-9.]+)?-(?:headers|tools|cloud-tools|lib-rust)-\d+\.\d+\.\d+-\d+/.test(
      lower,
    )
  );
}

function detectKernelMetaPackage(pkgNames: string[]): string | null {
  for (const raw of pkgNames) {
    const lower = raw.toLowerCase();
    if (lower.includes('oracle')) return 'linux-oracle';
    if (lower.includes('aws')) return 'linux-aws';
    if (lower.includes('gcp')) return 'linux-gcp';
    if (lower.includes('azure')) return 'linux-azure';
    if (lower.includes('lowlatency')) return 'linux-lowlatency';
    if (lower.includes('virtual')) return 'linux-virtual';
    if (lower.includes('generic')) return 'linux-generic';
  }
  return null;
}

function shellQuoteIfNeeded(value: string): string {
  return /\s/.test(value) ? `"${value}"` : value;
}

export function buildRemediationCommand(
  vuln: VulnerabilityDto,
): RemediationSuggestion {
  const fixed = primaryFixedVersion(vuln.fixedVersion);
  const packages =
    vuln.affectedPackages && vuln.affectedPackages.length > 0
      ? vuln.affectedPackages
      : [
          {
            pkgName: vuln.pkgName,
            installedVersion: vuln.installedVersion,
            fixedVersion: vuln.fixedVersion,
          },
        ];

  const uniquePkgNames = Array.from(new Set(packages.map((p) => p.pkgName)));
  const pkgListArg = uniquePkgNames.join(' ');
  const multi = uniquePkgNames.length > 1;

  if (vuln.layer === 'os') {
    const isAlpine =
      vuln.serverOsId === 'alpine' ||
      vuln.targetMetadata.packageManager === 'apk' ||
      vuln.targetIdentifier.startsWith('apk:');

    if (isAlpine) {
      return {
        label: 'Alpine APK Upgrade',
        command: `sudo apk update && sudo apk upgrade ${pkgListArg}`,
        note: multi
          ? `Upgrades all ${uniquePkgNames.length} affected Alpine packages for ${vuln.cveId}.`
          : fixed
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
      const isKernel = uniquePkgNames.some(
        (p) => p === 'kernel' || p.startsWith('kernel-'),
      );
      return {
        label: isKernel ? 'RHEL / Rocky Kernel Upgrade' : 'RHEL / Rocky / Fedora DNF Upgrade',
        command: isKernel
          ? 'sudo dnf upgrade -y kernel'
          : `sudo dnf upgrade -y ${pkgListArg}`,
        note: isKernel
          ? 'Installs the latest patched Linux kernel from configured DNF repositories.'
          : multi
            ? `Upgrades all ${uniquePkgNames.length} affected RPM packages for ${vuln.cveId}.`
            : fixed
              ? `Upgrades ${vuln.pkgName} to patched release ${fixed} or newer.`
              : `Checks configured DNF repositories for an updated ${vuln.pkgName} package.`,
        rebootNotice: isKernel
          ? 'Kernel patches take effect only after rebooting the host (sudo reboot).'
          : undefined,
      };
    }

    // Debian / Ubuntu: version-embedded Linux kernel packages must be upgraded via meta-package / apt upgrade
    const hasVersionedKernel = uniquePkgNames.some(isVersionedKernelPackage);
    if (hasVersionedKernel) {
      const metaPkg = detectKernelMetaPackage(uniquePkgNames);
      return {
        label: 'Ubuntu / Debian Kernel Upgrade',
        command:
          'sudo apt update && sudo apt upgrade -y && sudo apt autoremove --purge -y',
        note: metaPkg
          ? `Kernel package names embed their ABI version, so targeting "${vuln.pkgName}" directly will not switch to a newer kernel. Upgrading via apt (meta-package: ${metaPkg}) installs the latest patched kernel and cleans up old kernels.`
          : `Kernel package names embed their ABI version, so targeting "${vuln.pkgName}" directly will not switch to a newer kernel. Running apt upgrade installs the latest patched kernel release and cleans up old kernels.`,
        rebootNotice:
          'Kernel patches take effect only after rebooting the host (sudo reboot).',
      };
    }

    return {
      label: 'Ubuntu / Debian APT Upgrade',
      command: `sudo apt update && sudo apt install --only-upgrade -y ${pkgListArg}`,
      note: multi
        ? `Installs security updates for all ${uniquePkgNames.length} grouped packages affected by ${vuln.cveId} without upgrading unrelated packages.`
        : fixed
          ? `Installs security update ${fixed} for ${vuln.pkgName} without upgrading unrelated packages.`
          : `Checks configured security repositories for an updated ${vuln.pkgName} package.`,
    };
  }

  if (vuln.layer === 'nodejs') {
    const lockfile = vuln.targetMetadata.lockfile ?? 'package-lock.json';
    const pkgSpecs = Array.from(
      new Set(
        packages.map((p) => {
          const ver = primaryFixedVersion(p.fixedVersion);
          return ver ? `${p.pkgName}@${ver}` : `${p.pkgName}@latest`;
        }),
      ),
    ).join(' ');
    const projectDir = shellQuoteIfNeeded(vuln.targetIdentifier || '.');

    if (lockfile === 'pnpm-lock.yaml') {
      return {
        label: 'pnpm Dependency Update',
        command: `cd ${projectDir} && pnpm up ${pkgSpecs}`,
        note: multi
          ? `Updates all ${uniquePkgNames.length} affected dependencies and refreshes pnpm-lock.yaml.`
          : 'Updates the affected dependency and refreshes pnpm-lock.yaml.',
      };
    }
    if (lockfile === 'yarn.lock') {
      return {
        label: 'Yarn Dependency Update',
        command: `cd ${projectDir} && yarn upgrade ${pkgSpecs}`,
        note: multi
          ? `Upgrades all ${uniquePkgNames.length} affected dependencies and regenerates yarn.lock.`
          : 'Upgrades the dependency and regenerates yarn.lock.',
      };
    }
    return {
      label: 'npm Dependency Update',
      command: `cd ${projectDir} && npm install ${pkgSpecs}`,
      note: multi
        ? `Updates all ${uniquePkgNames.length} affected packages and refreshes package-lock.json.`
        : fixed
          ? `Updates ${vuln.pkgName} to ${fixed} and updates package-lock.json.`
          : `Updates ${vuln.pkgName} to the latest compatible release.`,
    };
  }

  // Docker layer — Compose-aware, zero redundant double-pull
  const imageRef = vuln.targetIdentifier || vuln.targetMetadata.image || '<image>';
  const imageUpdateStatus: RemediationSuggestion['imageUpdateStatus'] =
    vuln.targetUpdateAvailable === true
      ? 'available'
      : vuln.targetUpdateAvailable === false
        ? 'up-to-date'
        : null;

  if (vuln.targetComposeWorkDir) {
    const workDir = shellQuoteIfNeeded(vuln.targetComposeWorkDir);
    const service = vuln.targetComposeService?.trim();
    const command = service
      ? `cd ${workDir} && docker compose pull ${service} && docker compose up -d ${service}`
      : `cd ${workDir} && docker compose pull && docker compose up -d`;

    return {
      label: 'Docker Compose Update',
      command,
      note: service
        ? `Pulls the latest image for service "${service}" and recreates only that container in ${vuln.targetComposeWorkDir}.`
        : `Pulls updated images and recreates containers from ${vuln.targetComposeWorkDir}.`,
      imageUpdateStatus,
    };
  }

  return {
    label: 'Docker Image Pull',
    command: `docker pull ${imageRef}`,
    note: fixed
      ? `Pulls the latest image for ${imageRef} (target fix: ${vuln.pkgName} ${fixed}), then recreate the running container using the refreshed image.`
      : `Pulls the latest image for ${imageRef}, then recreate the running container using the refreshed image.`,
    imageUpdateStatus,
  };
}
