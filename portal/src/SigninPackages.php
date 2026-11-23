<?php

declare(strict_types=1);

namespace Portal;

defined('PORTAL_ROOT') || exit;

/**
 * The installers the agent installs by itself on Windows (computer policy "Install and update
 * SohobOTP Sign-in automatically"): SohobOTP Sign-in for each processor, and the Visual C++ x64
 * runtime its PHP engine needs. An administrator adds them once (portal-admin.php
 * signin-package-add); a newer Sign-in added later updates every such computer at its next
 * check-in, because the policy names each installer by version, size and SHA-256 (the agent
 * checks the download against them).
 *
 * The agent runs these installers as SYSTEM, so each one must come with a signature from the
 * OFFLINE release key (sohobotp-agent release sign-package), like the agent itself: the agent
 * checks it with the release key built into it. The portal key that signs the policy is not
 * enough: whoever controls the portal (or an administrator) could otherwise make every computer
 * run any program. When the portal knows the release key (release-key-set) it checks too.
 *
 * <data>/signin-packages/: signin-amd64.msi, signin-arm64.msi, vc_redist.x64.exe, manifest.json
 */
final class SigninPackages
{
    public const KINDS = [
        'signin/amd64' => ['file' => 'signin-amd64.msi', 'label' => 'SohobOTP Sign-in (Windows Intel/AMD)'],
        'signin/arm64' => ['file' => 'signin-arm64.msi', 'label' => 'SohobOTP Sign-in (Windows on ARM)'],
        'vcredist'     => ['file' => 'vc_redist.x64.exe', 'label' => 'Visual C++ runtime x64'],
    ];
    private const MSI_MAGIC = "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";
    private const MAX_SIZE = 200 * 1024 * 1024;

    public static function dir(): string
    {
        return Config::dataDir() . '/signin-packages';
    }

    /** @return array<string, array{version: string, sha256: string, size: int, added_at: int, file: string}> present installers */
    public static function all(): array
    {
        if (!is_file(self::dir() . '/manifest.json')) {
            return []; // none added yet (the folder does not exist)
        }
        $manifest = (new JsonStore(self::dir() . '/manifest.json'))->read();
        $out = [];
        foreach (self::KINDS as $kind => $meta) {
            $entry = $manifest[$kind] ?? null;
            $file = self::dir() . '/' . $meta['file'];
            if (is_array($entry) && is_file($file) && (int) filesize($file) === (int) ($entry['size'] ?? -1)) {
                $out[$kind] = ['version' => (string) $entry['version'], 'sha256' => (string) $entry['sha256'], 'size' => (int) $entry['size'],
                    'added_at' => (int) ($entry['added_at'] ?? 0), 'file' => $file, 'signature' => (string) ($entry['signature'] ?? '')];
            }
        }
        return $out;
    }

    /** The part of the Windows policy that names the installers (empty when none was added). Unsigned installers (added before signatures were required) are left out. */
    public static function policy(): array
    {
        $all = array_filter(self::all(), static fn (array $p): bool => '' !== $p['signature']);
        $signin = [];
        foreach (['amd64', 'arm64'] as $arch) {
            if (isset($all["signin/$arch"])) {
                $signin[$arch] = self::entry($all["signin/$arch"]);
            }
        }
        if ([] === $signin) {
            return [];
        }
        return ['signin_packages' => $signin] + (isset($all['vcredist']) ? ['vcredist' => self::entry($all['vcredist'])] : []);
    }

    /** @param array{version: string, sha256: string, size: int} $p */
    private static function entry(array $p): array
    {
        return ['version' => $p['version'], 'sha256' => $p['sha256'], 'size' => $p['size'], 'signature' => $p['signature']];
    }

    /** The file an agent asked for, when it is the one the policy names (same SHA-256). */
    public static function file(string $kind, string $sha256): ?string
    {
        $p = self::all()[$kind] ?? null;
        return null !== $p && hash_equals($p['sha256'], strtolower($sha256)) ? $p['file'] : null;
    }

    /** Installers shipped with the appliance image (windows-signin/dist and the VC++ runtime). */
    public const SHIPPED = '/usr/local/share/sohobotp/signin-packages';

    /**
     * Add the shipped installers the portal does not have yet (container start): Sign-in with
     * its signature file (stored "not signed" when this portal's release key is another one), the
     * Visual C++ runtime not signed (agent downloads only). Never replaces an installer an
     * administrator added. @return list<string> what was added
     */
    public static function seed(string $dir = self::SHIPPED): array
    {
        $have = self::all();
        $added = [];
        $files = ['signin/amd64' => 'SohobOTPSignIn.msi', 'signin/arm64' => 'SohobOTPSignIn_arm64.msi', 'vcredist' => 'vc_redist.x64.exe'];
        foreach ($files as $kind => $name) {
            $file = "$dir/$name";
            if (isset($have[$kind]) || !is_file($file)) {
                continue;
            }
            $signed = is_file("$file.sig.json") ? json_decode((string) file_get_contents("$file.sig.json"), true) : null;
            $plain = 'vcredist' === $kind ? ['kind' => 'vcredist', 'arch' => 'amd64', 'version' => '']
                : ['kind' => 'signin', 'arch' => substr($kind, 7), 'version' => (string) ($signed['version'] ?? '')];
            try {
                $result = self::add($file, is_array($signed) ? $signed : $plain);
            } catch (ValidationException) {
                try {
                    $result = self::add($file, $plain); // signed with another release key
                } catch (ValidationException) {
                    continue; // not usable (e.g. no version found): an administrator adds it
                }
            }
            $added[] = self::KINDS[$kind]['label'] . ' ' . $result['version'] . ($result['signed'] ? '' : ' (not signed: agent downloads only)');
        }
        return $added;
    }

    /** FileVersion from a Windows program's version resource (vc_redist.x64.exe), or ''. */
    public static function fileVersion(string $file): string
    {
        $data = (string) @file_get_contents($file, false, null, 0, 64 * 1024 * 1024);
        $key = mb_convert_encoding("FileVersion\0", 'UTF-16LE', 'UTF-8');
        $at = strrpos($data, $key);
        if (false === $at) {
            return '';
        }
        $at += strlen($key);
        while ($at + 1 < strlen($data) && "\0\0" === substr($data, $at, 2)) {
            $at += 2; // padding to the value
        }
        $value = '';
        for (; $at + 1 < strlen($data) && "\0\0" !== substr($data, $at, 2) && strlen($value) < 40; $at += 2) {
            $value .= substr($data, $at, 2);
        }
        $version = trim((string) mb_convert_encoding($value, 'UTF-8', 'UTF-16LE'));
        return preg_match('/^\d{1,5}(\.\d{1,5}){1,3}$/', $version) ? $version : '';
    }

    /** Bytes covered by an installer signature (same as the agent's release.PackageManifest.Message). */
    public static function message(array $m): string
    {
        return "sohobotp-package-v1\n{$m['kind']}\n{$m['arch']}\n{$m['version']}\n" . strtolower((string) $m['sha256']) . "\n{$m['size']}";
    }

    /**
     * Store an installer with its signature file (JSON from "sohobotp-agent release sign-package":
     * kind, arch, version, sha256, size, signature). The installer kind and version come from it.
     *
     * @return array{kind: string, version: string, sha256: string, size: int}
     */
    public static function add(string $file, array $signed): array
    {
        $pkind = (string) ($signed['kind'] ?? '');
        $arch = (string) ($signed['arch'] ?? '');
        $kind = 'signin' === $pkind ? "signin/$arch" : ('vcredist' === $pkind && 'amd64' === $arch ? 'vcredist' : '');
        if (!isset(self::KINDS[$kind])) {
            throw new ValidationException('Choose the installer (Sign-in for Intel/AMD or ARM, or the Visual C++ runtime), or add its signature file, which names it.');
        }
        // Without a signature file: stored "not signed". It goes into the agent downloads (the
        // administrator who runs one installs what came with it) but is never offered to
        // computers for automatic install or updates, which need the release key's signature.
        $isSigned = array_key_exists('signature', $signed);
        $version = (string) ($signed['version'] ?? '');
        if (!$isSigned && '' === $version && 'vcredist' === $kind) {
            $version = self::fileVersion($file); // Microsoft's installer carries its version
        }
        if (!preg_match('/^\d{1,5}(\.\d{1,5}){1,3}$/', $version)) {
            throw new ValidationException('Version: numbers and dots, like 1.0.2.0.');
        }
        $size = is_file($file) ? (int) filesize($file) : 0;
        if ($size < 100_000 || $size > self::MAX_SIZE) {
            throw new ValidationException('The file is not an installer (100 KB to 200 MB expected).');
        }
        $head = (string) file_get_contents($file, false, null, 0, 8);
        if ('vcredist' === $kind ? !str_starts_with($head, 'MZ') : self::MSI_MAGIC !== $head) {
            throw new ValidationException('vcredist' === $kind ? 'Not a Windows program (vc_redist.x64.exe expected).' : 'Not a Windows Installer package (.msi).');
        }
        $sha = (string) hash_file('sha256', $file);
        if ($isSigned && ($size !== (int) ($signed['size'] ?? -1) || !hash_equals($sha, strtolower((string) ($signed['sha256'] ?? ''))))) {
            throw new ValidationException('The installer does not match its signature file (size or SHA-256).');
        }
        $signature = $isSigned ? base64_decode((string) $signed['signature'], true) : '';
        if ($isSigned && (false === $signature || SODIUM_CRYPTO_SIGN_BYTES !== strlen($signature))) {
            throw new ValidationException('The signature file has no valid signature.');
        }
        $m = ['kind' => $pkind, 'arch' => $arch, 'version' => $version, 'sha256' => $sha, 'size' => $size];
        $key = AgentReleases::releaseKey();
        if ($isSigned && '' !== $key) {
            $pub = base64_decode($key, true);
            if (false === $pub || SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES !== strlen($pub) || !sodium_crypto_sign_verify_detached($signature, self::message($m), $pub)) {
                throw new ValidationException('The installer signature does not verify with the release key of this portal (' . AgentReleases::fingerprint() . ').');
            }
        }
        $dir = self::dir();
        if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
            throw new \RuntimeException('Cannot create the installers folder.');
        }
        $target = $dir . '/' . self::KINDS[$kind]['file'];
        if (!copy($file, "$target.new") || !rename("$target.new", $target)) {
            throw new \RuntimeException('Cannot store the installer.');
        }
        @chmod($target, 0600);
        if (!hash_equals($sha, (string) hash_file('sha256', $target))) {
            @unlink($target);
            throw new \RuntimeException('The installer changed while it was stored.');
        }
        $b64 = '' === $signature ? '' : base64_encode((string) $signature);
        $store = new JsonStore($dir . '/manifest.json');
        $store->update(static function (array &$m) use ($kind, $version, $sha, $size, $b64): void {
            $m[$kind] = ['version' => $version, 'sha256' => $sha, 'size' => $size, 'signature' => $b64, 'added_at' => time()];
        });
        // portal-admin.php runs as root (docker exec): the web server user must read them
        if (function_exists('posix_geteuid') && 0 === posix_geteuid() && false !== ($owner = @fileowner(Config::dataDir()))) {
            foreach ([$dir, $target, "$dir/manifest.json", "$dir/manifest.json.lock"] as $path) {
                if (file_exists($path)) {
                    @chown($path, $owner);
                }
            }
        }
        return ['kind' => $kind, 'version' => $version, 'sha256' => $sha, 'size' => $size, 'signed' => '' !== $b64];
    }
}
