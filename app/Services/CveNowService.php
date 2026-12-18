<?php

namespace App\Services;

use App\Models\Server;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\RequestException;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Storage;
use InvalidArgumentException;
use RuntimeException;

class CveNowService
{
    private const IMAGE_REVIEW_STATUSES = ['Verified image backport', 'Vendor backport verified'];

    private const RELEASE_REVIEW_STATUSES = ['Not affected', 'Withdrawn advisory'];

    public function collect(Server $server): array
    {
        $command = $this->inventoryCommand();
        $raw = instant_remote_process([$command], $server, timeout: 600, disableMultiplexing: true);
        if (! is_string($raw) || strlen($raw) > 16000000) {
            throw new RuntimeException('The software inventory could not be read.');
        }
        $data = json_decode($raw, true, flags: JSON_THROW_ON_ERROR);
        if (! isset($data['packages'], $data['runtimes'], $data['containers'])) {
            throw new RuntimeException('The software inventory is incomplete.');
        }

        return $this->identifyResources($server, $data);
    }

    public function identifyResources(Server $server, array $inventory): array
    {
        $resources = [];
        foreach ($server->applications()->loadMissing('environment.project') as $application) {
            if ($application->environment?->project?->team_id === $server->team_id) {
                $resources[$application->uuid] = ['name' => $application->name, 'type' => 'application'];
            }
        }
        foreach ($server->services()->whereHas('environment.project', fn ($q) => $q->whereTeamId($server->team_id))->get() as $service) {
            $resources[$service->uuid] = ['name' => $service->name, 'type' => 'service'];
        }
        foreach ($server->databases() as $database) {
            $database->loadMissing('environment.project');
            if ($database->environment?->project?->team_id === $server->team_id) {
                $resources[$database->uuid] = ['name' => $database->name, 'type' => 'database'];
            }
        }
        $label = function (string $container) use ($resources): string {
            foreach ($resources as $uuid => $resource) {
                if ($container === $uuid || str_starts_with($container, $uuid.'-')) {
                    return mb_substr($resource['name'], 0, 160);
                }
                if (str_ends_with($container, '-'.$uuid)) {
                    return mb_substr($resource['name'].($resource['type'] === 'service' ? ' / '.substr($container, 0, -strlen($uuid) - 1) : ''), 0, 160);
                }
            }

            return ['coolify' => 'racconify', 'coolify-db' => 'racconify / PostgreSQL', 'coolify-redis' => 'racconify / Redis', 'coolify-proxy' => 'Managed proxy', 'coolify-sentinel' => 'Server monitoring'][$container] ?? $container;
        };
        foreach (['packages', 'runtimes'] as $kind) {
            foreach ($inventory[$kind] ?? [] as $index => $record) {
                $inventory[$kind][$index]['container'] = $label($record['container']);
            }
        }
        foreach ($inventory['containers'] as $index => $container) {
            $inventory['containers'][$index]['resource'] = $label($container['name']);
        }

        return $inventory;
    }

    public function inventoryCommand(): string
    {
        $script = file_get_contents(resource_path('scripts/cve-inventory.py'));

        return 'python3 -c '.escapeshellarg('import base64; exec(base64.b64decode("'.base64_encode($script).'"))');
    }

    public function check(array $inventory): array
    {
        $packages = [];
        foreach ($inventory['packages'] ?? [] as $package) {
            try {
                $parsed = $this->parsePackages($package['ecosystem'].':'.$package['name'].'@'.$package['version'])[0];
            } catch (InvalidArgumentException) {
                $inventory['warnings'][] = 'An installed package has no supported exact release version and was skipped.';

                continue;
            }
            $key = $parsed['ecosystem'].':'.$parsed['name'].'@'.$parsed['version'];
            $packages[$key]['package'] = $parsed;
            $packages[$key]['contexts'][] = mb_substr($package['container'] ?? 'Host', 0, 160);
        }
        ksort($packages);
        $findings = [];
        foreach (array_chunk(array_keys($packages), 250) as $batch) {
            $submitted = array_map(fn ($key) => array_intersect_key($packages[$key]['package'], array_flip(['ecosystem', 'name', 'version'])), $batch);
            $data = $this->request('/api/v1/check', payload: ['packages' => $submitted]);
            if (($data['checked'] ?? null) !== count($batch) || ! is_array($data['affected'] ?? null) || ! array_is_list($data['affected']) || count($data['affected']) > 50000 || isset($data['complete']) && ! is_bool($data['complete'])) {
                throw new RuntimeException('CVE.now returned an incomplete package response.');
            }
            if (($data['complete'] ?? true) === false || ! empty($data['unsupported'])) {
                $inventory['warnings'][] = 'CVE.now could not confirm advisory coverage for some submitted packages. An empty result is not an all-clear.';
            }
            $ids = [];
            foreach ($data['affected'] as $entry) {
                if (! is_array($entry) || ! is_string($entry['id'] ?? null) || ! preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{2,100}$/', $entry['id'])) {
                    throw new RuntimeException('CVE.now returned an invalid advisory identifier.');
                }
                $ids[$entry['id']] = true;
            }
            $details = [];
            foreach (array_chunk(array_keys($ids), 25) as $advisoryIds) {
                try {
                    $response = $this->request('/api/v1/entries', ['ids' => implode(',', $advisoryIds)]);
                    if (! is_array($response['items'] ?? null) || ! array_is_list($response['items'])) {
                        throw new RuntimeException('CVE.now returned incomplete advisory metadata.');
                    }
                    foreach ($response['items'] as $detail) {
                        if (! is_array($detail) || ! in_array($detail['id'] ?? null, $advisoryIds, true) || ! $this->validPackageAdvisoryMetadata($detail)) {
                            throw new RuntimeException('CVE.now returned unrelated advisory metadata.');
                        }
                    }
                    foreach ($response['items'] as $detail) {
                        $details[$detail['id']] = $detail;
                    }
                } catch (\Throwable) {
                    $inventory['warnings'][] = 'Some full CVE.now advisory metadata is unavailable. Package matches are retained; existing image reviews may require revalidation.';
                }
            }
            foreach ($data['affected'] as $entry) {
                $matched = $entry['package'] ?? [];
                try {
                    $matchedPackage = $this->parsePackages(strtolower($matched['ecosystem'] ?? '').':'.($matched['name'] ?? '').'@'.($matched['version'] ?? ''))[0];
                } catch (InvalidArgumentException) {
                    throw new RuntimeException('CVE.now returned an invalid package match.');
                }
                $key = $matchedPackage['ecosystem'].':'.$matchedPackage['name'].'@'.$matchedPackage['version'];
                if (! in_array($key, $batch, true)) {
                    throw new RuntimeException('CVE.now returned a match outside the submitted inventory.');
                }
                $detail = $details[$entry['id']] ?? [];
                $advisory = [...$detail, 'id' => $entry['id'], 'title' => $entry['title'] ?? $detail['title'] ?? $entry['id'],
                    'severity' => $entry['severity'] ?? $detail['severity'] ?? null,
                    'aliases' => array_merge($detail['aliases'] ?? [], $entry['cves'] ?? [], $entry['advisories'] ?? []),
                    'exploitation' => ['kev' => is_array($detail['exploitation']['kev'] ?? null) || ($detail['exploitation']['kev'] ?? false) === true || ($entry['kev'] ?? false) === true || ($entry['activelyExploited'] ?? false) === true],
                ];
                $finding = $this->finding($advisory, $packages[$key]['package'], array_values(array_unique($packages[$key]['contexts'])), 'Package version match');
                if (array_key_exists('fixed', $entry)) {
                    if (! is_array($entry['fixed']) || ! array_is_list($entry['fixed']) || collect($entry['fixed'])->contains(fn ($version) => ! is_string($version))) {
                        throw new RuntimeException('CVE.now returned invalid fix versions.');
                    }
                    $finding['fixed'] = array_values(array_unique(array_map(fn ($version) => mb_substr($version, 0, 80), $entry['fixed'])));
                    sort($finding['fixed']);
                }
                $findings[$finding['id'].'|'.$key] = $finding;
            }
        }

        $technologyNames = ['php' => ['php'], 'node' => ['node', 'node.js', 'nodejs'], 'docker' => ['docker', 'docker engine', 'docker_engine', 'docker-ce', 'moby'], 'postgresql' => ['postgresql', 'postgres'], 'redis' => ['redis', 'redis server'], 'nginx' => ['nginx'], 'openssl' => ['openssl']];
        $entries = [];
        foreach ($technologyNames as $technology => $products) {
            $runtimes = array_values(array_filter($inventory['runtimes'] ?? [], fn ($r) => $r['name'] === $technology));
            if (! $runtimes) {
                continue;
            }
            $feed = $this->request('/feed', ['tech' => $technology, 'filter' => 'critical', 'format' => 'json']);
            if (! isset($feed['items']) || ! is_array($feed['items'])) {
                throw new RuntimeException('CVE.now returned an incomplete technology feed.');
            }
            $ids = [];
            foreach ($feed['items'] as $item) {
                $id = explode('#', $item['id'] ?? '')[0];
                if (preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{2,100}$/', $id)) {
                    $ids[$id] = true;
                }
                if (count($ids) >= 25) {
                    break;
                }
            }
            foreach (array_keys($ids) as $id) {
                $entry = $this->request('/api/v1/entries/'.$id);
                $entries[$id] = $entry;
                foreach ($entry['affected'] ?? [] as $affected) {
                    if (! in_array(strtolower($affected['product'] ?? $affected['package'] ?? ''), $products, true)) {
                        continue;
                    }
                    foreach ($runtimes as $runtime) {
                        $ranges = $affected['ranges'] ?? [];
                        $ambiguous = ! $ranges || collect($ranges)->contains(fn ($range) => ! isset($range['introduced']) || ! isset($range['fixed']) && ! isset($range['lastAffected']) && ! isset($range['last_affected']) || preg_match('/^\d+(?:\.\d+)?$/', $range['introduced'] ?? ''));
                        if ($ambiguous) {
                            $ranges = $this->primaryRuntimeRanges($id, $products);
                        }
                        $match = $ranges === null ? null : $this->inRanges($runtime['version'], $ranges);
                        if ($match === false) {
                            continue;
                        }
                        $package = ['ecosystem' => 'runtime', 'name' => $technology, 'version' => $runtime['version']];
                        $key = $id.'|runtime:'.$technology.'@'.$runtime['version'];
                        $contexts = array_unique([...($findings[$key]['contexts'] ?? []), $runtime['container']]);
                        $runtimeEntry = [...$entry, 'affected' => [$affected]];
                        $findings[$key] = $this->finding($runtimeEntry, $package, array_values($contexts), $match === true ? 'Runtime version range match' : 'Technology advisory. Check vendor applicability');
                    }
                }
            }
        }
        $enclaveUpdatedAt = null;
        try {
            $feed = $this->enclaveFeed();
            $findings = $this->enclaveFindings($feed['threats'], $inventory['runtimes'] ?? [], $technologyNames, $findings);
            $enclaveUpdatedAt = $feed['ranAt'];
        } catch (\Throwable) {
            $inventory['warnings'][] = 'Enclave threat intelligence is unavailable. CVE.now results are retained; exploitation signals may be incomplete.';
        }
        $findings = $this->withoutFixedRuntimeReleases($findings, $entries, $technologyNames);
        $zeroWire = ['briefings' => [], 'checked_at' => null];
        try {
            $zeroWire = app(ZeroWireService::class)->briefings($inventory, $findings);
        } catch (\Throwable) {
            $inventory['warnings'][] = 'Cloudflare Zero Wire is unavailable. CVE.now results are retained; briefing guidance may be incomplete.';
        }
        $findings = array_values($findings);
        usort($findings, fn ($a, $b) => $b['score'] <=> $a['score']);

        return ['checked_at' => now()->toIso8601String(), 'packages_checked' => count($packages), 'containers' => $inventory['containers'] ?? [], 'runtimes' => $inventory['runtimes'] ?? [], 'warnings' => array_values(array_unique($inventory['warnings'] ?? [])), 'zero_wire_briefings' => $zeroWire['briefings'], 'zero_wire_checked_at' => $zeroWire['checked_at'], 'findings' => $findings, 'enclave_updated_at' => $enclaveUpdatedAt, 'error' => null];
    }

    private function validPackageAdvisoryMetadata(array $detail): bool
    {
        foreach (['title', 'modifiedAt'] as $field) {
            if (isset($detail[$field]) && ! is_string($detail[$field])) {
                return false;
            }
        }
        foreach (['aliases', 'affected'] as $field) {
            if (isset($detail[$field]) && (! is_array($detail[$field]) || ! array_is_list($detail[$field]))) {
                return false;
            }
        }
        foreach ($detail['aliases'] ?? [] as $alias) {
            if (! is_string($alias)) {
                return false;
            }
        }
        if (isset($detail['severity']) && (! is_array($detail['severity']) || isset($detail['severity']['cvss']) && (! is_numeric($detail['severity']['cvss']) || $detail['severity']['cvss'] < 0 || $detail['severity']['cvss'] > 10))) {
            return false;
        }
        if (isset($detail['exploitation']) && ! is_array($detail['exploitation'])) {
            return false;
        }
        $kev = $detail['exploitation']['kev'] ?? null;
        if ($kev !== null && ! is_bool($kev) && ! is_array($kev)) {
            return false;
        }
        foreach ($detail['affected'] ?? [] as $affected) {
            if (! is_array($affected) || isset($affected['package']) && ! is_string($affected['package']) || isset($affected['ranges']) && (! is_array($affected['ranges']) || ! array_is_list($affected['ranges']))) {
                return false;
            }
            foreach ($affected['ranges'] ?? [] as $range) {
                if (! is_array($range) || isset($range['fixed']) && ! is_string($range['fixed'])) {
                    return false;
                }
            }
        }

        return true;
    }

    private function enclaveFeed(): array
    {
        return Cache::remember('enclave:threat-feed:v1', 3600, function () {
            $response = Http::acceptJson()->connectTimeout(5)->timeout(20)->withOptions(['allow_redirects' => false])->get('https://api.enclave.ai/v1/threats');
            $response->throw();
            $feed = $response->json();
            if ($response->redirect() || ! is_array($feed) || ($feed['ok'] ?? null) !== true || ! is_string($feed['ranAt'] ?? null) || strtotime($feed['ranAt']) === false || ! is_array($feed['threats'] ?? null) || ! array_is_list($feed['threats']) || count($feed['threats']) > 10000) {
                throw new RuntimeException('Enclave returned an incomplete threat feed.');
            }
            foreach ($feed['threats'] as $threat) {
                if (! is_array($threat) || ! is_string($threat['cveId'] ?? null) || ! preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{2,100}$/', $threat['cveId']) || ! in_array($threat['stage'] ?? null, ['no_exploit', 'exploit_public', 'reported', 'exploited'], true) || ! is_array($threat['products'] ?? null) || ! is_array($threat['affected'] ?? null) || ! is_array($threat['aliases'] ?? null)) {
                    throw new RuntimeException('Enclave returned an invalid threat.');
                }
            }

            return $feed;
        });
    }

    private function enclaveFindings(array $threats, array $runtimes, array $technologyNames, array $findings): array
    {
        foreach ($threats as $threat) {
            $id = $threat['cveId'];
            $intelligence = ['url' => 'https://app.enclave.ai/threat-feed/'.rawurlencode($id), 'id' => $id, 'stage' => $threat['stage'], 'ransomware' => ($threat['knownRansomware'] ?? false) === true];
            $products = array_map('strtolower', [...$threat['products'], ...array_column($threat['affected'], 'product')]);
            foreach ($technologyNames as $technology => $names) {
                $installed = array_filter($runtimes, fn ($runtime) => $runtime['name'] === $technology);
                if (! $installed || ! array_intersect($names, $products)) {
                    continue;
                }
                $ranges = $this->primaryRuntimeRanges($id, $names);
                foreach ($installed as $runtime) {
                    $key = $id.'|runtime:'.$technology.'@'.$runtime['version'];
                    foreach ($threat['aliases'] as $alias) {
                        $aliasKey = $alias.'|runtime:'.$technology.'@'.$runtime['version'];
                        if (isset($findings[$aliasKey])) {
                            $key = $aliasKey;
                            break;
                        }
                    }
                    $existing = $findings[$key] ?? null;
                    if (! $existing || $existing['kind'] === 'Technology advisory. Check vendor applicability') {
                        $match = $ranges === null ? null : $this->inRanges($runtime['version'], $ranges);
                        if ($match === false) {
                            unset($findings[$key]);

                            continue;
                        }
                        if (! $existing || $match === true) {
                            $entry = ['id' => $existing['id'] ?? $id, 'title' => $threat['name'] ?? $id, 'modifiedAt' => $threat['updatedAt'] ?? null, 'severity' => ['cvss' => $threat['cvss'] ?? 0], 'exploitation' => ['kev' => $existing['known_exploited'] ?? false], 'affected' => [['ranges' => $ranges ?? []]]];
                            $findings[$key] = $this->finding($entry, ['ecosystem' => 'runtime', 'name' => $technology, 'version' => $runtime['version']], $existing['contexts'] ?? [], $match === true ? 'Runtime version range match' : 'Technology advisory. Check vendor applicability');
                            $findings[$key]['url'] = $existing['url'] ?? $intelligence['url'];
                        }
                    }
                    $findings[$key]['contexts'] = array_values(array_unique([...$findings[$key]['contexts'], $runtime['container']]));
                }
            }
            foreach ($findings as $key => $finding) {
                if ($finding['id'] === $id || in_array($finding['id'], $threat['aliases'], true)) {
                    $findings[$key]['enclave'] = $intelligence;
                    $findings[$key]['known_exploited'] = $finding['known_exploited'] || $threat['stage'] === 'exploited';
                }
            }
        }

        return $findings;
    }

    private function primaryRuntimeRanges(string $id, array $products): ?array
    {
        if (! preg_match('/^CVE-(\d{4})-(\d{4,})$/', $id, $parts)) {
            return null;
        }
        $url = 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/'.$parts[1].'/'.substr($parts[2], 0, -3).'xxx/'.$id.'.json';
        try {
            $record = Cache::remember('cve-now:primary:'.$id, 3600, fn () => Http::acceptJson()->connectTimeout(5)->timeout(15)->withOptions(['allow_redirects' => false])->get($url)->throw()->json());
            if (($record['cveMetadata']['cveId'] ?? '') !== $id || ($record['cveMetadata']['state'] ?? '') !== 'PUBLISHED') {
                return null;
            }
            $ranges = [];
            foreach ($record['containers']['cna']['affected'] ?? [] as $product) {
                if (! in_array(strtolower($product['product'] ?? ''), $products, true)) {
                    continue;
                }
                foreach ($product['versions'] ?? [] as $version) {
                    if (($version['status'] ?? '') !== 'affected') {
                        continue;
                    }
                    $start = $version['version'] ?? '';
                    if (! preg_match('/^\d+(?:\.\d+){0,3}(?:\.(?:\*|x))?$/i', $start) || ! empty($version['changes'])) {
                        return null;
                    }
                    $range = ['introduced' => $start];
                    if (isset($version['lessThan'])) {
                        $range['fixed'] = $version['lessThan'];
                    } else {
                        $range['lastAffected'] = $version['lessThanOrEqual'] ?? $start;
                    }
                    $ranges[] = $range;
                }
            }

            return $ranges ?: null;
        } catch (\Throwable) {
            return null;
        }
    }

    private function withoutFixedRuntimeReleases(array $findings, array $entries, array $technologyNames): array
    {
        foreach ($findings as $key => $finding) {
            if ($finding['ecosystem'] !== 'runtime' || ! isset($technologyNames[$finding['package']])) {
                continue;
            }
            try {
                $entries[$finding['id']] ??= $this->advisoryDetail($finding['id']);
            } catch (\Throwable) {
                continue;
            }
            if ($this->pastFixedRelease($finding['version'], $entries[$finding['id']], $technologyNames[$finding['package']])) {
                unset($findings[$key]);
            }
        }

        return $findings;
    }

    /**
     * Whether the installed release is at or past a vendor fix on its own release branch.
     * A branch is the shortest version prefix that tells the listed fixes apart, and never shorter than the major version.
     */
    public function pastFixedRelease(string $version, array $entry, array $products): bool
    {
        if (! preg_match('/^v?\d+(?:\.\d+){1,3}$/', $version)) {
            return false;
        }
        $version = ltrim($version, 'v');
        $fixed = [];
        $ranges = [];
        foreach (is_array($entry['fixedInByProduct'] ?? null) ? $entry['fixedInByProduct'] : [] as $group) {
            if (is_array($group) && is_string($group['product'] ?? null) && in_array(strtolower($group['product']), $products, true) && is_array($group['versions'] ?? null)) {
                array_push($fixed, ...array_values($group['versions']));
            }
        }
        foreach (is_array($entry['affected'] ?? null) ? $entry['affected'] : [] as $affected) {
            $product = is_array($affected) ? ($affected['product'] ?? $affected['package'] ?? null) : null;
            if (is_string($product) && in_array(strtolower($product), $products, true) && is_array($affected['ranges'] ?? null)) {
                foreach ($affected['ranges'] as $range) {
                    $fixed[] = is_array($range) ? ($range['fixed'] ?? null) : null;
                    if (is_array($range)) {
                        $ranges[] = $range;
                    }
                }
            }
        }
        $fixed = array_values(array_unique(array_map(fn ($release) => ltrim($release, 'v'), array_filter($fixed, fn ($release) => is_string($release) && preg_match('/^v?\d+(?:\.\d+){1,3}$/', $release)))));
        $installed = array_map('intval', explode('.', $version));
        foreach ($fixed as $release) {
            $parts = array_map('intval', explode('.', $release));
            $branchLength = count($parts) - 1;
            if (count($fixed) > 1) {
                $shared = 0;
                foreach ($fixed as $other) {
                    if ($other === $release) {
                        continue;
                    }
                    $otherParts = array_map('intval', explode('.', $other));
                    $length = 0;
                    while ($length < min(count($parts), count($otherParts)) && $parts[$length] === $otherParts[$length]) {
                        $length++;
                    }
                    $shared = max($shared, $length);
                }
                $branchLength = min($branchLength, $shared + 1);
            }
            $branchLength = max(1, $branchLength);
            if (array_slice($installed, 0, $branchLength) === array_slice($parts, 0, $branchLength) && version_compare($version, $release, '>=')
                && ! $this->reintroducedAfter($version, $release, $ranges)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether a later affected range, introduced at or after a fix, contains the installed release again.
     */
    private function reintroducedAfter(string $version, string $release, array $ranges): bool
    {
        foreach ($ranges as $range) {
            $introduced = $range['introduced'] ?? null;
            if (is_string($introduced) && preg_match('/^v?\d+(?:\.\d+){0,3}$/', $introduced) && version_compare(ltrim($introduced, 'v'), $release, '>=')
                && $this->inRanges($version, [$range]) === true) {
                return true;
            }
        }

        return false;
    }

    /**
     * The full CVE.now entry, including exploitation, SSVC and exposure data that the batch endpoint omits.
     * An advisory that CVE.now does not know yet returns an empty entry.
     */
    public function advisoryDetail(string $id): array
    {
        if (! preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{2,100}$/', $id)) {
            throw new InvalidArgumentException('Invalid advisory identifier.');
        }

        return Cache::remember('cve-now:entry:'.$id, 86400, function () use ($id) {
            try {
                $entry = $this->request('/api/v1/entries/'.$id);
            } catch (RequestException $exception) {
                if ($exception->response->status() === 404) {
                    return [];
                }
                throw $exception;
            }
            $identifiers = array_map('strtoupper', array_filter([$entry['id'] ?? $id, ...(is_array($entry['aliases'] ?? null) ? array_values($entry['aliases']) : [])], 'is_string'));
            if (! in_array(strtoupper($id), $identifiers, true)) {
                throw new RuntimeException('CVE.now returned an unrelated advisory.');
            }

            return $entry;
        });
    }

    /**
     * Resource names, as used in finding contexts, mapped to whether Coolify publishes them to the internet.
     * Names that are missing here could not be classified.
     */
    public function resourceExposure(Server $server): array
    {
        $exposure = [];
        $mark = function (string $name, bool $public) use (&$exposure): void {
            $name = mb_substr($name, 0, 160);
            $exposure[$name] = ($exposure[$name] ?? false) || $public;
        };
        foreach ($server->applications()->loadMissing('environment.project') as $application) {
            if ($application->environment?->project?->team_id === $server->team_id) {
                // A Compose application is published through the domains of its services.
                $mark($application->name, filled($application->fqdn) || filled($application->ports_mappings) || $application->maintenanceDomains()->isNotEmpty());
            }
        }
        foreach ($server->services()->with(['applications', 'databases'])->whereHas('environment.project', fn ($q) => $q->whereTeamId($server->team_id))->get() as $service) {
            $servicePublic = false;
            foreach ($service->applications as $application) {
                $mark($service->name.' / '.$application->name, filled($application->fqdn));
                $servicePublic = $servicePublic || filled($application->fqdn);
            }
            foreach ($service->databases as $database) {
                $mark($service->name.' / '.$database->name, (bool) $database->is_public);
                $servicePublic = $servicePublic || $database->is_public;
            }
            $mark($service->name, $servicePublic);
        }
        foreach ($server->databases() as $database) {
            $database->loadMissing('environment.project');
            if ($database->environment?->project?->team_id === $server->team_id) {
                $mark($database->name, (bool) $database->is_public);
            }
        }
        foreach (['racconify / PostgreSQL', 'racconify / Redis', 'Server monitoring'] as $internal) {
            $mark($internal, false);
        }

        return $exposure;
    }

    public function notificationKey(array $finding): string
    {
        return $finding['id'].'|'.$finding['ecosystem'].'|'.$finding['package'];
    }

    /**
     * Decide how a new confirmed finding is announced: urgent sends a message now, digest waits for the daily summary and quiet stays on the dashboard.
     */
    public function notificationUrgency(array $finding, array $detail, array $exposure): string
    {
        if (($detail['status'] ?? null) === 'rejected') {
            return 'quiet';
        }
        $exploitation = is_array($detail['exploitation'] ?? null) ? $detail['exploitation'] : [];
        $ssvc = is_array($detail['ssvc'] ?? null) ? ($detail['ssvc']['exploitation'] ?? null) : null;
        if ($finding['known_exploited'] || $this->hasSignal($exploitation['kev'] ?? null) || $ssvc === 'active' || ($detail['exposure'] ?? null) === 'Actively exploited') {
            return 'urgent';
        }
        if (($detail['exposure'] ?? null) === 'Specific setups only') {
            return 'quiet';
        }
        $exploitAvailable = $ssvc === 'poc' || collect(['epssReached', 'exploitDb', 'metasploit', 'nuclei', 'githubPoc'])->contains(fn ($signal) => $this->hasSignal($exploitation[$signal] ?? null));
        $internetFacing = ! $finding['contexts'] || collect($finding['contexts'])->contains(fn ($context) => $exposure[$context] ?? true);
        if ($exploitAvailable && $internetFacing) {
            return 'urgent';
        }

        return $finding['score'] >= 7 ? 'digest' : 'quiet';
    }

    private function hasSignal(mixed $value): bool
    {
        if (! is_array($value)) {
            return (bool) $value;
        }

        return collect($value)->contains(fn ($item) => is_array($item) ? $item !== [] : filled($item));
    }

    /**
     * Image backport reviews stay bound to the exact container images. Not affected and withdrawn reviews
     * depend only on the advisory and installed release. Neither form changes when CVE.now edits an advisory.
     */
    public function findingFingerprint(array $finding, array $report, ?string $status = null): ?string
    {
        $subject = ['review-v2', $finding['id'], $finding['ecosystem'], $finding['package'], $finding['version']];
        if (in_array($status, self::RELEASE_REVIEW_STATUSES, true)) {
            return hash('sha256', json_encode($subject, JSON_THROW_ON_ERROR));
        }
        $images = $this->contextImages($finding, $report);

        return $images === null ? null : hash('sha256', json_encode([...$subject, $images], JSON_THROW_ON_ERROR));
    }

    /**
     * The fingerprint stored by reviews before review-v2. It also covered the advisory edit time and fix list.
     */
    private function legacyFindingFingerprint(array $finding, array $report): ?string
    {
        $images = $this->contextImages($finding, $report);

        return $images === null ? null : hash('sha256', json_encode([$finding['id'], $finding['ecosystem'], $finding['package'], $finding['version'], $finding['advisory_modified_at'] ?? null, $finding['fixed'] ?? [], $images], JSON_THROW_ON_ERROR));
    }

    private function contextImages(array $finding, array $report): ?array
    {
        $images = [];
        foreach ($finding['contexts'] ?? [] as $context) {
            $ids = [];
            foreach ($report['containers'] ?? [] as $container) {
                if (($container['resource'] ?? $container['name']) !== $context) {
                    continue;
                }
                if (! preg_match('/^sha256:[a-f0-9]{64}$/', $container['image_id'] ?? '')) {
                    return null;
                }
                $ids[] = $container['image_id'];
            }
            if (! $ids) {
                return null;
            }
            $ids = array_values(array_unique($ids));
            sort($ids);
            $images[$context] = $ids;
        }
        if (! $images) {
            return null;
        }
        ksort($images);

        return $images;
    }

    private function reviewMatches(array $review, array $finding, array $fingerprints): bool
    {
        if (empty($review['reason']) || ! filter_var($review['source'] ?? '', FILTER_VALIDATE_URL) || parse_url($review['source'], PHP_URL_SCHEME) !== 'https') {
            return false;
        }
        $status = $review['status'] ?? '';
        $accepted = match (true) {
            in_array($status, self::IMAGE_REVIEW_STATUSES, true) => [$fingerprints['image'], $fingerprints['legacy']],
            in_array($status, self::RELEASE_REVIEW_STATUSES, true) => [$fingerprints['release'], $fingerprints['image'], $fingerprints['legacy']],
            default => [],
        };
        if (is_string($review['fingerprint'] ?? null) && in_array($review['fingerprint'], array_filter($accepted), true)) {
            return true;
        }

        // Earlier release reviews also recorded their subject. Match it so advisory edits no longer void them.
        return in_array($status, self::RELEASE_REVIEW_STATUSES, true)
            && ($review['id'] ?? null) === $finding['id'] && ($review['package'] ?? null) === $finding['package'] && ($review['version'] ?? null) === $finding['version']
            && ($review['ecosystem'] ?? $finding['ecosystem']) === $finding['ecosystem'];
    }

    public function applyReviews(array $report, array $reviews): array
    {
        $active = [];
        $reviewed = [];
        $seen = [];
        foreach ([...$report['findings'], ...($report['reviewed_findings'] ?? [])] as $finding) {
            unset($finding['review']);
            $key = json_encode([$finding['id'], $finding['ecosystem'], $finding['package'], $finding['version'], $finding['contexts']], JSON_THROW_ON_ERROR);
            if (isset($seen[$key])) {
                continue;
            }
            $seen[$key] = true;
            $fingerprints = ['image' => $this->findingFingerprint($finding, $report), 'release' => $this->findingFingerprint($finding, $report, 'Not affected'), 'legacy' => $this->legacyFindingFingerprint($finding, $report)];
            $review = collect($reviews)->first(fn ($review) => is_array($review) && $this->reviewMatches($review, $finding, $fingerprints));
            if ($review) {
                $reviewed[] = [...$finding, 'review' => $review];
            } else {
                $active[] = $finding;
            }
        }

        return [...$report, 'findings' => $active, 'reviewed_findings' => $reviewed, 'reviews' => $reviews];
    }

    private function request(string $path, array $query = [], ?array $payload = null): array
    {
        $key = 'cve-now:http:'.hash('sha256', $path.json_encode([$query, $payload]));

        return Cache::remember($key, 3600, function () use ($path, $query, $payload) {
            $url = 'https://cve.now'.$path;
            for ($redirects = 0; $redirects < 4; $redirects++) {
                $response = Http::acceptJson()->connectTimeout(5)->timeout(25)->retry([500, 2000], 0, fn ($exception) => $exception instanceof ConnectionException || ($exception instanceof RequestException && ($exception->response->serverError() || $exception->response->status() === 429)))->withOptions(['allow_redirects' => false]);
                $response = $payload === null ? $response->get($url, $query) : $response->post($url, $payload);
                if ($response->redirect()) {
                    if ($payload !== null) {
                        throw new RuntimeException('CVE.now redirected the package inventory request.');
                    }
                    $next = $response->header('Location');
                    if (str_starts_with($next, '/') && ! str_starts_with($next, '//')) {
                        $next = 'https://cve.now'.$next;
                    }
                    $host = parse_url($next, PHP_URL_HOST);
                    $safeHost = $host === 'cve.now' || ($host === 'f9gkulwameaj0boi.public.blob.vercel-storage.com' && str_starts_with(parse_url($next, PHP_URL_PATH) ?? '', '/public/entries/'));
                    if (parse_url($next, PHP_URL_SCHEME) !== 'https' || ! $safeHost || parse_url($next, PHP_URL_USER) || parse_url($next, PHP_URL_PORT)) {
                        throw new RuntimeException('CVE.now returned an unsafe redirect.');
                    }
                    $url = $next;
                    $query = [];

                    continue;
                }
                $response->throw();
                $data = $response->json();
                if (! is_array($data)) {
                    throw new RuntimeException('CVE.now returned invalid JSON.');
                }

                return $data;
            }
            throw new RuntimeException('CVE.now redirected too many times.');
        });
    }

    public function inRanges(string $version, array $ranges): ?bool
    {
        if (! preg_match('/^v?\d+(?:\.\d+){1,3}(?:[-+][A-Za-z0-9.-]+)?$/', $version) || ! $ranges) {
            return null;
        }
        $version = ltrim($version, 'v');
        $unknown = false;
        foreach ($ranges as $range) {
            if (! array_intersect(['introduced', 'fixed', 'limit', 'lastAffected', 'last_affected'], array_keys($range))) {
                $unknown = true;

                continue;
            }
            $start = ltrim($range['introduced'] ?? '0', 'v');
            $fixed = $range['fixed'] ?? $range['limit'] ?? null;
            $last = $range['lastAffected'] ?? $range['last_affected'] ?? null;
            $branchEnd = null;
            $uncertainFix = false;
            if ($start === '*') {
                $start = '0';
            } elseif ($wildcard = $this->wildcardBounds($start)) {
                [$start, $branchEnd] = $wildcard;
            }
            if ($fixed && ($wildcard = $this->wildcardBounds($fixed))) {
                $fixed = $wildcard[1];
                $uncertainFix = true;
            }
            if ($last && ($wildcard = $this->wildcardBounds($last))) {
                $branchEnd = $wildcard[1];
                $last = null;
            }
            $invalid = false;
            foreach (array_filter([$start === '0' ? null : $start, $fixed, $last]) as $boundary) {
                if (! preg_match('/^v?\d+(?:\.\d+){0,3}(?:[-+][A-Za-z0-9.-]+)?$/', $boundary)) {
                    $invalid = true;
                }
            }
            if ($invalid) {
                $unknown = true;

                continue;
            }
            if (($start === '0' || version_compare($version, $start, '>=')) && (! $branchEnd || version_compare($version, $branchEnd, '<')) && (! $fixed || version_compare($version, ltrim($fixed, 'v'), '<')) && (! $last || version_compare($version, ltrim($last, 'v'), '<='))) {
                if (! $uncertainFix) {
                    return true;
                }
                $unknown = true;
            }
        }

        return $unknown ? null : false;
    }

    private function wildcardBounds(string $version): ?array
    {
        if (! preg_match('/^v?(\d+(?:\.\d+){0,2})\.(?:\*|x)$/i', $version, $matches)) {
            return null;
        }
        $parts = array_map('intval', explode('.', $matches[1]));
        $upper = $parts;
        $upper[count($upper) - 1]++;

        return [implode('.', array_pad($parts, 3, 0)), implode('.', array_pad($upper, 3, 0))];
    }

    private function finding(array $entry, array $package, array $contexts, string $kind): array
    {
        $id = $entry['id'] ?? '';
        if (! preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{2,100}$/', $id)) {
            throw new RuntimeException('CVE.now returned an invalid advisory identifier.');
        }
        $fixed = [];
        foreach ($entry['affected'] ?? [] as $affected) {
            if ($package['ecosystem'] !== 'runtime' && $this->packageName($package['ecosystem'], $affected['package'] ?? '') !== $package['name']) {
                continue;
            }
            foreach ($affected['ranges'] ?? [] as $range) {
                if (isset($range['fixed'])) {
                    $fixed[] = mb_substr($range['fixed'], 0, 80);
                }
            }
        }
        $fixed = array_values(array_unique($fixed));
        sort($fixed);

        $cveIds = array_values(array_unique(array_filter([$id, ...(is_array($entry['aliases'] ?? null) ? $entry['aliases'] : [])], fn ($alias) => is_string($alias) && preg_match('/^CVE-\d{4}-\d{4,}$/', $alias))));

        return ['id' => $id, 'title' => mb_substr($entry['title'] ?? $entry['originalDescription'] ?? $id, 0, 500), 'score' => (float) ($entry['severity']['cvss'] ?? 0), 'known_exploited' => (bool) ($entry['exploitation']['kev'] ?? false), 'package' => $package['name'], 'version' => $package['version'], 'ecosystem' => $package['ecosystem'], 'contexts' => $contexts, 'kind' => $kind, 'fixed' => $fixed, 'advisory_modified_at' => $entry['modifiedAt'] ?? null, 'cve_ids' => $cveIds, 'url' => 'https://cve.now/'.rawurlencode($id)];
    }

    public function parsePackages(string $text): array
    {
        $packages = [];
        $lines = preg_split('/\R/', trim($text));
        if (count($lines) > 200) {
            throw new InvalidArgumentException('Use at most 200 additional packages.');
        }
        foreach ($lines as $line) {
            if (trim($line) === '') {
                continue;
            }
            if (! preg_match('/^(npm|packagist|pypi|nuget|go|crates\.io|rubygems|maven):([A-Za-z0-9@][A-Za-z0-9._@\/+:-]{0,180})@(v?\d[A-Za-z0-9.+_-]{0,79})$/', trim($line), $matches)) {
                throw new InvalidArgumentException('Use ecosystem:package@exact-version, for example npm:next@16.4.2.');
            }
            $packages[] = ['ecosystem' => $matches[1], 'name' => $this->packageName($matches[1], $matches[2]), 'version' => ltrim($matches[3], 'v'), 'container' => 'Additional technology'];
        }

        return $packages;
    }

    private function packageName(string $ecosystem, string $name): string
    {
        if ($ecosystem === 'pypi') {
            return preg_replace('/[-_.]+/', '-', strtolower($name));
        }

        return in_array($ecosystem, ['npm', 'packagist', 'nuget'], true) ? strtolower($name) : $name;
    }

    public function report(Server $server): array
    {
        return $this->readFile($server, 'report');
    }

    public function settings(Server $server): array
    {
        return $this->readFile($server, 'settings');
    }

    private function readFile(Server $server, string $kind): array
    {
        $path = $this->path($server, $kind);

        return Storage::disk('local')->exists($path) ? json_decode(Storage::disk('local')->get($path), true, flags: JSON_THROW_ON_ERROR) : [];
    }

    public function saveReport(Server $server, array $data): void
    {
        Storage::disk('local')->put($this->path($server, 'report'), json_encode($data, JSON_THROW_ON_ERROR), 'private');
    }

    public function savePackages(Server $server, string $text): void
    {
        $this->parsePackages($text);
        Storage::disk('local')->put($this->path($server, 'settings'), json_encode(['packages' => $text], JSON_THROW_ON_ERROR), 'private');
    }

    public function recordFailure(Server $server, array $recommendations = []): void
    {
        $this->saveReport($server, [...$this->report($server), ...$recommendations, 'error' => 'The vulnerability check failed. Previous vulnerability results are retained. Detected software and vendor recommendations may be newer.', 'failed_at' => now()->toIso8601String()]);
    }

    private function path(Server $server, string $kind): string
    {
        if (! preg_match('/^[A-Za-z0-9_-]+$/', $server->uuid)) {
            throw new InvalidArgumentException('Invalid server identifier.');
        }

        return 'security/cve-now/'.$server->uuid.'-'.$kind.'.json';
    }
}
