<?php

use Illuminate\Support\Facades\Http;

function cveCheckRoutes(array $entries): array
{
    return [
        'cve.now/api/v1/check' => Http::response(['checked' => 1, 'affected' => array_map(fn ($entry) => [
            'id' => $entry['id'], 'title' => $entry['title'] ?? $entry['id'],
            'severity' => $entry['severity'] ?? null, 'package' => $entry['matched'],
            'kev' => $entry['exploitation']['kev'] ?? false,
            'fixed' => collect($entry['affected'] ?? [])->flatMap(fn ($affected) => array_column($affected['ranges'] ?? [], 'fixed'))->unique()->values()->all(),
            'cves' => array_values(array_filter($entry['aliases'] ?? [], fn ($id) => is_string($id) && preg_match('/^CVE-\d{4}-\d{4,}$/', $id))),
        ], $entries)]),
        'cve.now/api/v1/entries?*' => Http::response(['items' => $entries, 'missing' => []]),
    ];
}

/**
 * Fakes the optional feeds that a test does not care about with empty answers, so the check makes no real request.
 * Call it after the test's own Http::fake(), and only for feeds that the test does not fake itself.
 */
function fakeQuietCveFeeds(string ...$feeds): void
{
    $routes = [
        'zero-wire' => ['radar.cloudflare.com/zero-wire/feed*' => Http::response(['version' => 'https://jsonfeed.org/version/1.1', 'items' => []])],
        'enclave' => ['api.enclave.ai/v1/threats' => Http::response(['ok' => true, 'ranAt' => '2026-11-01T00:00:00Z', 'threats' => []])],
        'cve-record' => ['raw.githubusercontent.com/CVEProject/*' => Http::response('', 404)],
        'cve-entries' => ['cve.now/api/v1/entries*' => Http::response('', 404)],
    ];

    Http::fake(array_merge(...array_map(fn (string $feed): array => $routes[$feed], $feeds)));
}
