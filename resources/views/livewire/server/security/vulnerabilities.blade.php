<div wire:poll.30s>
    <x-slot:title>{{ $server->name }} > Vulnerabilities | racconify</x-slot>
    <livewire:server.navbar :server="$server" />
    <div class="server-settings-workspace application-settings-workspace mt-4 grid w-full min-w-0 gap-8 lg:mt-0 xl:grid-cols-[210px_minmax(0,1fr)]">
        <x-server.sidebar :server="$server" activeMenu="security" activeSubMenu="cve-now" />
        <div class="application-settings-form flex min-w-0 flex-col gap-6">
            <x-application.settings-section title="Vulnerabilities" helper="Installed software checked against CVE.now, with Enclave intelligence and Cloudflare Zero Wire briefings.">
                <x-slot:actions><x-forms.button wire:click="refreshReport" :disabled="$pending || !$enabled">{{ $pending ? 'Check in progress' : 'Check now' }}</x-forms.button></x-slot:actions>
                @error('monitoring')<x-callout type="warning" :title="$message" />@enderror
                @if (!$enabled)<x-callout type="warning" title="Monitoring is disabled for this installation" />@endif
                <p class="text-sm text-neutral-600 dark:text-fg-dim">Automatic checks run hourly. New high and critical version matches use your existing server patch notification channels. Advisories with uncertain version applicability stay on this page without triggering alerts. Names and versions are sent to CVE.now. Enclave and Cloudflare Zero Wire public feeds are matched locally without uploading inventory. Credentials, source code and lockfiles are not uploaded.</p>
                @if ($report['enclave_updated_at'] ?? null)<p class="mt-3 text-sm text-neutral-600 dark:text-fg-dim">Enclave feed refreshed {{ \Illuminate\Support\Carbon::parse($report['enclave_updated_at'])->diffForHumans() }}.</p>@endif
                @if ($report['zero_wire_checked_at'] ?? null)<p class="mt-3 text-sm text-neutral-600 dark:text-fg-dim">Cloudflare Zero Wire checked {{ \Illuminate\Support\Carbon::parse($report['zero_wire_checked_at'])->diffForHumans() }}.</p>@endif
                @if (isset($report['inventory_checked_at']))<p class="mt-3 text-sm text-neutral-600 dark:text-fg-dim">Software inventory checked {{ \Illuminate\Support\Carbon::parse($report['inventory_checked_at'])->diffForHumans() }}.</p>@endif
                @if ($report['error'] ?? null)<x-callout type="danger" title="Check could not finish">{{ $report['error'] }} Last successful results remain below.</x-callout>@endif
                @if (isset($report['checked_at']))
                    <p class="mt-3 text-sm text-neutral-600 dark:text-fg-dim">Last completed vulnerability check {{ \Illuminate\Support\Carbon::parse($report['checked_at'])->diffForHumans() }}. {{ $report['packages_checked'] }} distinct package versions checked across {{ count($report['containers']) }} containers.</p>
                    @if (\Illuminate\Support\Carbon::parse($report['checked_at'])->lt(now()->subHours(3)))<x-callout type="warning" title="These results are stale. Run a new check." />@endif
                @else
                    <x-empty size="sm" title="No completed check yet" description="Run a check to discover installed packages and review relevant advisories." icon-name="shield-alert" />
                @endif
            </x-application.settings-section>
            @if (isset($report['checked_at']) || isset($report['software']))
                @if (isset($report['software']))
                    <x-application.settings-section title="Detected software and update recommendations" helper="Vendor releases are checked for the installed release line. Recommendations never change software automatically.">
                        @if (!empty($report['host']))<p class="mb-3 text-xs text-neutral-600 dark:text-fg-dim">{{ $report['host']['os'] ?? '' }} · Kernel {{ $report['host']['kernel'] ?? '' }}</p>@endif
                        @forelse ($report['software'] as $software)
                            <details wire:ignore.self class="border-b border-neutral-200 py-3 dark:border-white/[0.08]" wire:key="software-{{ hash('sha256', $software['technology'].$software['version'].($software['revision'] ?? '')) }}">
                                <summary class="cursor-pointer text-sm"><span class="font-medium">{{ $software['name'] }} {{ $software['version'] }}</span> · {{ $software['status'] }}{{ $software['target'] ? '. Vendor target: '.$software['target'] : '' }}</summary>
                                <p class="mt-2 break-words text-xs">{{ implode(', ', $software['contexts']) }}</p>
                                @if ($software['revision'] ?? null)<p class="mt-2 break-words font-mono text-xs">Build {{ $software['revision'] }}</p>@endif
                                <p class="mt-2 text-xs text-neutral-600 dark:text-fg-dim">{{ $software['recommendation'] }}</p>
                                @if ($software['url'])<a class="mt-2 inline-block text-xs underline" href="{{ $software['url'] }}" target="_blank" rel="noopener noreferrer">Official releases</a>@endif
                            </details>
                        @empty
                            <p class="text-sm">No supported runtime or framework version was detected. Review the running resources below.</p>
                        @endforelse
                    </x-application.settings-section>
                    <x-application.settings-section title="Security dependency update plan" helper="Advisory fix versions grouped by affected application. Confirm vendor applicability before upgrading.">
                        @forelse ($report['package_updates'] ?? [] as $update)
                            <details wire:ignore.self class="border-b border-neutral-200 py-3 dark:border-white/[0.08]" wire:key="package-update-{{ hash('sha256', $update['ecosystem'].$update['package'].$update['version']) }}">
                                <summary class="cursor-pointer text-sm"><span class="font-medium">{{ $update['package'] }} {{ $update['version'] }}</span> · {{ $update['status'] }}{{ $update['target'] ? '. Candidate: '.$update['target'] : '. No verified target.' }}</summary>
                                <p class="mt-2 break-words text-xs">{{ implode(', ', $update['contexts']) }}</p>
                                <p class="mt-2 text-xs text-neutral-600 dark:text-fg-dim">{{ $update['recommendation'] }}</p>
                                <div class="mt-2 flex flex-wrap gap-2 text-xs">@foreach ($update['advisories'] as $advisory)<a class="underline" href="{{ $advisory['url'] }}" target="_blank" rel="noopener noreferrer">{{ $advisory['id'] }}</a>@endforeach</div>
                            </details>
                        @empty
                            <p class="text-sm">No dependency fix plan was generated from the checked advisories. This does not certify that the dependencies are safe.</p>
                        @endforelse
                    </x-application.settings-section>
                    <x-application.settings-section title="Running applications and infrastructure" helper="Resources mapped to their racconify names. Detected packages may include optional or build-time dependencies.">
                        @foreach ($report['resources'] ?? [] as $resource)
                            <details wire:ignore.self class="border-b border-neutral-200 py-3 dark:border-white/[0.08]" wire:key="running-resource-{{ hash('sha256', $resource['name']) }}">
                                <summary class="cursor-pointer text-sm font-medium">{{ $resource['resource'] ?? $resource['name'] }}</summary>
                                <p class="mt-2 break-words text-xs">{{ $resource['software'] ? implode(', ', $resource['software']) : 'No supported software version detector matched this image. Manual vendor review is required.' }}</p>
                                <p class="mt-2 break-words font-mono text-xs text-neutral-600 dark:text-fg-dim">Image: {{ $resource['image'] }}</p>
                            </details>
                        @endforeach
                    </x-application.settings-section>
                @endif
                @if (isset($report['checked_at']))
                @if ($report['zero_wire_checked_at'] ?? null)
                <x-application.settings-section title="Cloudflare Zero Wire briefings" helper="Guidance for detected technologies and matching CVEs. Technology relevance alone does not confirm that your installed version is affected. Cloudflare mitigation guidance does not prove your deployment is protected.">
                    @forelse ($report['zero_wire_briefings'] as $briefing)
                        <details class="border-b border-neutral-200 py-3 dark:border-white/[0.08]" wire:key="zero-wire-{{ hash('sha256', $briefing['url']) }}">
                            <summary class="cursor-pointer text-sm font-medium">{{ $briefing['title'] }}</summary>
                            <p class="mt-2 text-sm">{{ $briefing['summary'] }}</p>
                            <p class="mt-2 break-words text-xs">Relevant resources: {{ implode(', ', $briefing['contexts']) }}. Cloudflare reviewed: {{ $briefing['reviewed_at'] }}.</p>
                            <p class="mt-2 text-xs">{{ $briefing['matched_cves'] ? 'CVEs also present in this scan: '.implode(', ', $briefing['matched_cves']) : 'Technology guidance only. No matching CVE found in this scan.' }}</p>
                            <p class="mt-2 break-words text-xs">Briefing CVEs: {{ implode(', ', $briefing['cves']) ?: 'None listed' }}.</p>
                            <ol class="mt-2 list-decimal space-y-2 pl-5 text-xs">@foreach ($briefing['steps'] as $step)<li>{{ $step }}</li>@endforeach</ol>
                            <a class="mt-2 inline-block text-xs underline" href="{{ $briefing['url'] }}" target="_blank" rel="noopener noreferrer">Read Cloudflare briefing and sources</a>
                        </details>
                    @empty
                        <p class="text-sm">No relevant briefings in the current Zero Wire feed. This does not certify that the server is vulnerability-free.</p>
                    @endforelse
                </x-application.settings-section>
                @endif
                <x-application.settings-section title="Advisory matches" helper="Version matches require deployment and vendor-backport review. No packages are changed automatically.">
                    @forelse (array_slice($report['findings'], ($page - 1) * 25, 25) as $finding)
                        <div class="border-b border-neutral-200 py-4 last:border-0 dark:border-white/[0.08]" wire:key="{{ hash('sha256', $finding['id'].$finding['ecosystem'].$finding['package'].$finding['version']) }}">
                            <div class="flex flex-wrap items-center justify-between gap-2"><a class="font-medium underline" href="{{ $finding['url'] }}" target="_blank" rel="noopener noreferrer">{{ $finding['id'] }}</a><span class="font-mono text-xs">CVSS {{ $finding['score'] ?: 'Unscored' }}</span></div>
                            <p class="mt-1 text-sm">{{ $finding['title'] }}</p>
                            <p class="mt-2 break-words font-mono text-xs">{{ $finding['package'] }} {{ $finding['version'] }} · {{ implode(', ', $finding['contexts']) }}</p>
                            <p class="mt-1 text-xs text-neutral-600 dark:text-fg-dim">{{ $finding['kind'] }}. {{ $finding['fixed'] ? 'Advisory fix versions: '.implode(', ', $finding['fixed']) : 'No fix version supplied by this source.' }}</p>
                            @if (isset($finding['enclave']))<p class="mt-2 text-xs"><a class="underline" href="{{ $finding['enclave']['url'] }}" target="_blank" rel="noopener noreferrer">Enclave</a>: {{ ['no_exploit' => 'No public exploit reported', 'exploit_public' => 'Public exploit available', 'reported' => 'Exploitation reported, unconfirmed', 'exploited' => 'Exploited in the wild'][$finding['enclave']['stage']] ?? 'Review threat intelligence' }}{{ $finding['enclave']['ransomware'] ? '. Ransomware use reported.' : '.' }}</p>@endif
                            @if (!empty($finding['cwes']))<div class="mt-2 flex flex-wrap gap-2 text-xs" aria-label="CWE weakness classifications">@foreach ($finding['cwes'] as $cwe)<a class="underline" href="{{ $cwe['url'] }}" target="_blank" rel="noopener noreferrer">{{ $cwe['id'] }}{{ $cwe['name'] ? ': '.$cwe['name'] : '' }}</a>@endforeach</div>@endif
                        </div>
                    @empty
                        <x-empty size="sm" title="No matches in the checked inventory" description="This does not certify that the server is vulnerability-free. Coverage depends on inventory and published version data." icon-name="check-circle" />
                    @endforelse
                    <div class="mt-4 flex items-center justify-between gap-3 text-sm">
                        <x-forms.button wire:click="$set('page', {{ $page - 1 }})" :disabled="$page <= 1">Previous</x-forms.button>
                        <span>Page {{ $page }} of {{ $pages }}. {{ count($report['findings']) }} matches.</span>
                        <x-forms.button wire:click="$set('page', {{ $page + 1 }})" :disabled="$page >= $pages">Next</x-forms.button>
                    </div>
                </x-application.settings-section>
                @if (!empty($report['reviewed_findings']))
                <x-application.settings-section title="Verified fixes and vendor reviews" helper="Reviews apply to the exact deployed images. Changing an image requires a new review.">
                    @foreach ($report['reviewed_findings'] as $finding)
                        <details class="border-b border-neutral-200 py-3 dark:border-white/[0.08]" wire:key="reviewed-{{ $finding['review']['fingerprint'] }}">
                            <summary class="cursor-pointer text-sm">{{ $finding['id'] }} · {{ $finding['package'] }} {{ $finding['version'] }} · {{ $finding['review']['status'] }}</summary>
                            <p class="mt-2 text-xs">{{ implode(', ', $finding['contexts']) }}</p>
                            <p class="mt-2 text-xs">{{ $finding['review']['reason'] }}</p>
                            <a class="mt-2 inline-block text-xs underline" href="{{ $finding['review']['source'] }}" target="_blank" rel="noopener noreferrer">Verification source</a>
                            @if (!empty($finding['cwes']))<div class="mt-2 flex flex-wrap gap-2 text-xs" aria-label="CWE weakness classifications">@foreach ($finding['cwes'] as $cwe)<a class="underline" href="{{ $cwe['url'] }}" target="_blank" rel="noopener noreferrer">{{ $cwe['id'] }}{{ $cwe['name'] ? ': '.$cwe['name'] : '' }}</a>@endforeach</div>@endif
                        </details>
                    @endforeach
                </x-application.settings-section>
                @endif
                @if (!isset($report['software']))
                <x-application.settings-section title="Detected runtimes" helper="Versions read from the running server and containers.">
                    @foreach ($report['runtimes'] as $runtime)<p class="break-words py-1 font-mono text-xs">{{ $runtime['container'] }} · {{ $runtime['name'] }} {{ $runtime['version'] }}</p>@endforeach
                </x-application.settings-section>
                @endif
                @endif
            @endif
            <x-application.settings-section title="Additional technologies" helper="Track exact package releases outside the detected containers. One ecosystem:package@version per line.">
                <form wire:submit="savePackages" class="flex flex-col gap-3">
                    <x-forms.textarea id="additionalPackages" wire:model="additionalPackages" label="Packages" placeholder="npm:next@16.4.2" />
                    <p class="text-xs text-neutral-600 dark:text-fg-dim">Supported: npm, packagist, pypi, nuget, go, crates.io, rubygems and maven.</p>
                    <x-forms.button type="submit">Save and check</x-forms.button>
                </form>
            </x-application.settings-section>
            <x-callout type="info" title="Coverage and source">
                Checks cover discovered npm, Composer and NuGet packages, plus recent critical PHP, Node.js, Docker, PostgreSQL, Redis, Nginx and OpenSSL runtime advisories. <a class="underline" href="https://app.enclave.ai/threat-feed" target="_blank" rel="noopener noreferrer">Enclave Threat Feed</a> adds exploitation signals to matching advisory IDs and discovers additional advisories for these runtimes. <a class="underline" href="https://radar.cloudflare.com/zero-wire" target="_blank" rel="noopener noreferrer">Cloudflare Zero Wire</a> adds locally matched briefing guidance. It does not change version matches, severity or exploitation flags. Additional runtime version ranges and fix versions are checked against CVE.org records; unverified ranges remain review-only. Vendor release recommendations also cover detected Bun, ASP.NET Core, MongoDB, proxies and other supported software. A newer release is not proof of a vulnerability; an older version may include distribution backports. Unidentified binaries and compiled dependencies are not fully covered. Use <a class="underline" href="{{ route('server.security.patches', ['server_uuid' => $server->uuid]) }}" {{ wireNavigate() }}>Server patching</a> for operating system updates. CVE.now merges advisory sources; its model-written summaries are not used to decide matches. <a class="underline" href="https://cve.now/" target="_blank" rel="noopener noreferrer">CVE.now</a> summaries are CC-BY 4.0. Uses NVD data; not endorsed by NVD.
                <p class="mt-2"><a class="underline" href="https://cwe.mitre.org/" target="_blank" rel="noopener noreferrer">CWE</a> labels describe weakness types mapped in published CVE records. They do not prove that installed software is affected and do not change alerts. Missing labels do not mean no weakness exists. Names are cached from MITRE's public API; no server inventory is sent to MITRE. CWE™ content: Copyright &copy; 2006–2026 The MITRE Corporation. <a class="underline" href="{{ asset('cwe-terms.txt') }}" target="_blank" rel="noopener noreferrer">CWE terms of use</a>.</p>
                @foreach ($report['warnings'] ?? [] as $warning)<p>{{ $warning }}</p>@endforeach
            </x-callout>
        </div>
    </div>
</div>
