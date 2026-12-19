<?php
declare(strict_types=1);

namespace Portal;

defined('PORTAL_ROOT') || exit;

/**
 * What the portal and each computer said to each other: check-ins, settings sent and applied,
 * downloads, Windows sign-ins and refused requests with the reason. Shown on the computer's page
 * and on "Activity log". It helps to find out why a computer does not work; the audit trail
 * stays the record of who changed what.
 *
 * One file per computer (<data>/endpoint-log/<id>.json, the last KEEP lines); requests that no
 * known computer sent go to "unknown". The same line again soon after only raises its counter,
 * so an ordinary check-in every minute is one line, and a silence starts a new one.
 *
 * Never log codes, passwords, secrets or tokens here. Writing never fails a request.
 */
final class AgentLog
{
    public const UNKNOWN = 'unknown';
    public const KEEP = 300;
    /** Computers read for the list of all computers (the most recently active ones). */
    private const MAX_FILES = 200;
    /** The same line within this time is counted, not repeated (seconds). */
    private const SAME_WITHIN = 900;

    public const KINDS = [
        'checkin' => 'Check-in',
        'settings' => 'Settings',
        'software' => 'Agent and Sign-in software',
        'signin' => 'Windows sign-in',
        'setup' => 'QR code set-up',
        'portal' => 'Changed in the portal',
        'alert' => 'Alert from the computer',
        'refused' => 'Refused request',
    ];
    public const RESULTS = ['ok' => 'OK', 'info' => 'Info', 'problem' => 'Problem'];

    /** One line of add(). $repeat false: always its own line (sign-ins). */
    public static function line(string $kind, string $result, string $text, bool $repeat = true): array
    {
        return ['kind' => $kind, 'result' => $result, 'text' => $text, 'repeat' => $repeat];
    }

    /** @param list<array> $lines from line() */
    public static function add(string $id, array $lines, string $ip = '', int $interval = 60): void
    {
        if ([] === $lines) {
            return;
        }
        try {
            $now = time();
            $within = max(self::SAME_WITHIN, 3 * $interval);
            self::store($id)->update(static function (array &$data) use ($lines, $ip, $now, $within): void {
                $log = array_values($data['lines'] ?? []);
                foreach ($lines as $line) {
                    $text = self::clean($line['text'], 400);
                    $from = self::clean($ip, 45);
                    // among the last few lines: two alternating messages must not fill the log
                    for ($i = count($log) - 1, $stop = max(0, count($log) - 5); $line['repeat'] && $i >= $stop; $i--) {
                        $old = $log[$i];
                        if ($old['kind'] === $line['kind'] && $old['result'] === $line['result'] && $old['text'] === $text && $old['ip'] === $from && $old['at'] >= $now - $within) {
                            $log[$i]['at'] = $now;
                            $log[$i]['count']++;
                            continue 2;
                        }
                    }
                    $log[] = ['first' => $now, 'at' => $now, 'count' => 1, 'kind' => $line['kind'], 'result' => $line['result'], 'text' => $text, 'ip' => $from];
                }
                $data['lines'] = array_slice($log, -self::KEEP);
            });
        } catch (\Throwable $error) {
            error_log('SohobOTP activity log: ' . $error->getMessage());
        }
    }

    /** @return list<array> lines of one computer, newest first */
    public static function of(string $id): array
    {
        if (!is_file(self::dir() . "/$id.json")) {
            return [];
        }
        $lines = array_reverse(array_values(self::store($id)->read()['lines'] ?? []));
        usort($lines, static fn (array $a, array $b): int => $b['at'] <=> $a['at']); // stable: last written first
        return array_map(static fn (array $line): array => $line + ['endpoint' => $id], $lines);
    }

    /** @return list<array> lines of the most recently active computers, newest first */
    public static function all(): array
    {
        $files = [];
        foreach (glob(self::dir() . '/*.json') ?: [] as $file) {
            $files[basename($file, '.json')] = (int) @filemtime($file);
        }
        arsort($files);
        $lines = [];
        foreach (array_keys(array_slice($files, 0, self::MAX_FILES, true)) as $id) {
            array_push($lines, ...self::of((string) $id));
        }
        usort($lines, static fn (array $a, array $b): int => $b['at'] <=> $a['at']);
        return $lines;
    }

    public static function forget(string $id): void
    {
        if (preg_match('/^[0-9a-f]{20}$/', $id)) {
            @unlink(self::dir() . "/$id.json");
            @unlink(self::dir() . "/$id.json.lock");
        }
    }

    private static function clean(string $text, int $max): string
    {
        return mb_substr(trim((string) preg_replace('/[\x00-\x1f\x7f]+/', ' ', mb_scrub($text, 'UTF-8'))), 0, $max);
    }

    private static function store(string $id): JsonStore
    {
        if (self::UNKNOWN !== $id && !preg_match('/^[0-9a-f]{20}$/', $id)) {
            throw new \InvalidArgumentException('Invalid endpoint id.');
        }
        return new JsonStore(self::dir() . "/$id.json");
    }

    private static function dir(): string
    {
        $dir = Config::ensureDataDir() . '/endpoint-log';
        if (!is_dir($dir) && !@mkdir($dir, 0700) && !is_dir($dir)) {
            throw new \RuntimeException('Cannot create the activity log folder.');
        }
        return $dir;
    }
}
