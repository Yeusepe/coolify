<?php

namespace App\Notifications\Server;

use App\Models\Server;
use App\Notifications\CustomEmailNotification;
use App\Notifications\Dto\DiscordMessage;
use App\Notifications\Dto\PushoverMessage;
use App\Notifications\Dto\SlackMessage;
use Illuminate\Notifications\Messages\MailMessage;

class VulnerabilitiesFound extends CustomEmailNotification
{
    public function __construct(public Server $server, public array $findings, public bool $digest = false)
    {
        $this->onQueue('high');
    }

    public function via(object $notifiable): array
    {
        return $notifiable->getEnabledChannels('server_patch');
    }

    private function url(): string
    {
        return base_url().'/server/'.$this->server->uuid.'/security/cve-now';
    }

    private function title(): string
    {
        return $this->digest ? 'Daily vulnerability summary' : 'Vulnerability review';
    }

    private function description(): string
    {
        $ids = array_values(array_unique(array_column($this->findings, 'id')));
        $examples = implode(', ', array_slice($ids, 0, 8)).(count($ids) > 8 ? ' and '.(count($ids) - 8).' more' : '');
        if ($this->digest) {
            return count($this->findings).' new high-severity version matches have no known exploitation and no public exploit on an internet-facing resource: '.$examples.'. Review them during normal maintenance.';
        }

        return count($this->findings).' new version matches are known exploited or have a public exploit on an internet-facing resource: '.$examples.'. Check deployment and vendor-backport status.';
    }

    public function toDiscord(): DiscordMessage
    {
        return new DiscordMessage(title: 'racconify: '.$this->title().' on '.mb_substr($this->server->name, 0, 100), description: $this->description()."\n[Review vulnerabilities](".$this->url().')', color: $this->digest ? DiscordMessage::warningColor() : DiscordMessage::errorColor());
    }

    public function toMail(): MailMessage
    {
        return (new MailMessage)->subject('racconify: '.$this->title().' on '.$this->server->name)->line($this->description())->action('Review vulnerabilities', $this->url());
    }

    public function toTelegram(): array
    {
        return ['message' => 'racconify: '.$this->description(), 'buttons' => [['text' => 'Review vulnerabilities', 'url' => $this->url()]]];
    }

    public function toSlack(): SlackMessage
    {
        return new SlackMessage(title: 'racconify: '.$this->title(), description: $this->description().' '.$this->url(), color: $this->digest ? SlackMessage::warningColor() : SlackMessage::errorColor());
    }

    public function toPushover(): PushoverMessage
    {
        return new PushoverMessage(title: $this->title(), level: $this->digest ? 'info' : 'warning', message: $this->description().' '.$this->url());
    }

    public function toWebhook(): array
    {
        return ['event' => $this->digest ? 'server_vulnerability_digest' : 'server_vulnerability_review', 'server_uuid' => $this->server->uuid, 'count' => count($this->findings), 'advisories' => array_values(array_unique(array_column($this->findings, 'id'))), 'url' => $this->url()];
    }
}
