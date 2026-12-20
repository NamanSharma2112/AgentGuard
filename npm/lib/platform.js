'use strict';

// Release targets, keyed by Node's process.platform and process.arch.
// Every one is built and smoke-tested on a native runner before a release.
const OS = { linux: 'linux', darwin: 'darwin', win32: 'windows' };
const ARCH = { x64: 'amd64', arm64: 'arm64' };

const SUPPORTED = [
  'Linux x64', 'Linux arm64', 'macOS x64 (Intel)', 'macOS arm64 (Apple Silicon)',
  'Windows x64', 'Windows arm64',
];

class UnsupportedPlatformError extends Error {}

/**
 * Returns the release target for a Node platform and architecture, such as
 * { os: 'linux', arch: 'amd64', key: 'linux_amd64', exe: 'agentguard',
 *   npmPackage: 'agentguard-linux-x64' }.
 */
function target(platform = process.platform, arch = process.arch) {
  const os = OS[platform];
  const goarch = ARCH[arch];
  if (!os || !goarch) {
    throw new UnsupportedPlatformError(
      `AgentGuard has no prebuilt binary for ${platform}/${arch}. ` +
        `Supported: ${SUPPORTED.join(', ')}. ` +
        'You can build it from source with Go 1.24+ ' +
        '(go install github.com/NamanSharma2112/AgentGuard/cmd/agentguard@latest) ' +
        'and set AGENTGUARD_BINARY to its path.');
  }
  return {
    os,
    arch: goarch,
    key: `${os}_${goarch}`,
    exe: os === 'windows' ? 'agentguard.exe' : 'agentguard',
    // The optional dependency that carries this platform's binary.
    npmPackage: `agentguard-${platform}-${arch}`,
  };
}

module.exports = { target, UnsupportedPlatformError, SUPPORTED };
