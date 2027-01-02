<?php

namespace App\Models;

use App\Config\Config;
use App\Http\ApiError;
use App\Http\Json;
use App\Support\EscapeDebug;
use App\Support\HttpClient;
use App\Support\JsonValue;
use Generator;
use Illuminate\Database\Query\JoinClause;
use stdClass;
use UnexpectedValueException;

/**
 * The data of the Send controls policy (src/db/models/org_policy/send_controls.rs).
 * It absorbs the legacy policies Disable Send and Send Options: like upstream,
 * the three are kept in sync in both directions, so that clients that only know
 * the legacy ones enforce the same, and Sends are checked against all of them.
 */
final class SendControls
{
    private const array POLICIES = [OrgPolicy::TYPE_DISABLE_SEND, OrgPolicy::TYPE_SEND_OPTIONS, OrgPolicy::TYPE_SEND_CONTROLS];

    /**
     * SendWhoCanAccessType: anyone, with a password, or specific people by email verification.
     */
    private const int ACCESS_ANY = 0;

    private const int ACCESS_PASSWORD = 1;

    private const int ACCESS_SPECIFIC_PEOPLE = 2;

    /**
     * The fields in the order of the Rust struct.
     */
    private const array FIELDS = ['disableSend', 'disableHideEmail', 'whoCanAccess', 'allowedDomains', 'deletionHours', 'allowedSendTypes'];

    private bool $disableSend = false;

    private bool $disableHideEmail = false;

    private ?int $whoCanAccess = null;

    private ?string $allowedDomains = null;

    private ?int $deletionHours = null;

    /**
     * @var ?list<int>
     */
    private ?array $allowedSendTypes = null;

    private function __construct() {}

    /**
     * OrgPolicy::send_policy_data: checks the data of a Send policy before it
     * is saved, and returns what to store. Other policies keep theirs.
     *
     * @throws ApiError
     */
    public static function policyData(int $type, bool $enabled, mixed $data): mixed
    {
        if (! in_array($type, self::POLICIES, true)) {
            return $data;
        }
        // validate_policy_data
        if ($data !== null && ! $data instanceof stdClass) {
            throw ApiError::message('Invalid policy data');
        }

        if ($type === OrgPolicy::TYPE_SEND_OPTIONS) {
            try {
                self::disablesHidingEmail($data);
            } catch (UnexpectedValueException) {
                throw ApiError::message('Invalid data for SendOptions policy.');
            }
        }
        if ($type !== OrgPolicy::TYPE_SEND_CONTROLS) {
            return $data;
        }

        $controls = self::parse($data);
        if ($controls->allowedDomains !== null) {
            self::parseAllowedDomains($controls->allowedDomains);
        }
        // Without mail nobody could create or open such a Send. Turning the policy off stays possible.
        if ($enabled && $controls->whoCanAccess === self::ACCESS_SPECIFIC_PEOPLE && ! app(Config::class)->mailEnabled()) {
            throw ApiError::message("Email is disabled on this server, so Sends with email verification can't be required");
        }

        return $controls->toArray();
    }

    /**
     * OrgPolicy::sync_send_policies: mirrors a saved Send policy into the others.
     *
     * @throws ApiError
     */
    public static function sync(OrgPolicy $saved): void
    {
        if (! in_array($saved->atype, self::POLICIES, true)) {
            return;
        }
        $policies = OrgPolicy::findByOrg($saved->org_uuid);
        $findOrNew = static fn (int $type): OrgPolicy => $policies->first(static fn (OrgPolicy $policy): bool => $policy->atype === $type)
            ?? OrgPolicy::new($saved->org_uuid, $type, false, 'null');

        if ($saved->atype === OrgPolicy::TYPE_SEND_CONTROLS) {
            $data = self::ofPolicy($saved);
            $disableSend = $findOrNew(OrgPolicy::TYPE_DISABLE_SEND);
            $disableSend->enabled = $saved->enabled && $data->disableSend;
            $disableSend->save();
            $sendOptions = $findOrNew(OrgPolicy::TYPE_SEND_OPTIONS);
            $sendOptions->enabled = $saved->enabled && $data->disableHideEmail;
            $sendOptions->data = Json::encode(['disableHideEmail' => $data->disableHideEmail]);
            $sendOptions->save();

            return;
        }

        $controls = $findOrNew(OrgPolicy::TYPE_SEND_CONTROLS);
        $data = self::ofPolicy($controls);
        [$data->disableSend, $data->disableHideEmail] = self::legacyOptions($policies);
        // Turning a legacy policy off must not switch off the restrictions only Send controls has.
        $controls->enabled = $controls->enabled || $data->disableSend || $data->disableHideEmail;
        $controls->data = Json::encode($data->toArray());
        $controls->save();
    }

    /**
     * OrgPolicy::synthesize_send_controls: until Send controls is saved, it is
     * derived from the legacy policies, so that the policy editor shows what
     * is enforced instead of turning it off with the next save.
     *
     * @param  iterable<OrgPolicy>  $policies  The organization's
     */
    public static function synthesize(string $orgUuid, iterable $policies): OrgPolicy
    {
        $controls = new self;
        [$controls->disableSend, $controls->disableHideEmail] = self::legacyOptions($policies);

        return OrgPolicy::new($orgUuid, OrgPolicy::TYPE_SEND_CONTROLS, $controls->disableSend || $controls->disableHideEmail,
            Json::encode(Json::sorted($controls->toArray())));
    }

    /**
     * OrgPolicy::check_send: the Send as it would be saved, against the Send
     * policies of every organization in which the user is an accepted or
     * confirmed member, but no owner or admin.
     *
     * @throws ApiError
     */
    public static function check(string $userUuid, Send $send): void
    {
        $policies = OrgPolicy::query()
            ->select('org_policies.*')
            ->join('users_organizations', function (JoinClause $join) use ($userUuid): void {
                $join->on('users_organizations.org_uuid', '=', 'org_policies.org_uuid')->where('users_organizations.user_uuid', '=', $userUuid);
            })
            ->whereIn('users_organizations.status', [Membership::STATUS_ACCEPTED, Membership::STATUS_CONFIRMED])
            ->whereNotIn('users_organizations.atype', [Membership::TYPE_OWNER, Membership::TYPE_ADMIN])
            ->where('org_policies.enabled', true)
            ->whereIn('org_policies.atype', self::POLICIES)
            ->get();

        $controls = new self;
        $domainLists = [];
        foreach ($policies as $policy) {
            if ($policy->atype === OrgPolicy::TYPE_DISABLE_SEND) {
                $controls->disableSend = true;
            } elseif ($policy->atype === OrgPolicy::TYPE_SEND_OPTIONS) {
                $controls->disableHideEmail = $controls->disableHideEmail || self::hideEmailDisabled($policy);
            } else {
                $data = self::ofPolicy($policy);
                // The domain lists stay apart: every organization must allow each recipient.
                if ($data->whoCanAccess === self::ACCESS_SPECIFIC_PEOPLE && $data->allowedDomains !== null) {
                    $domainLists[] = $data->allowedDomains;
                }
                $controls->merge($data);
            }
        }
        $controls->checkSend($send, $domainLists);
    }

    /**
     * Merges all but the domains. The most restrictive access type wins
     * (specific people, then password, then any).
     */
    private function merge(self $other): void
    {
        $this->disableSend = $this->disableSend || $other->disableSend;
        $this->disableHideEmail = $this->disableHideEmail || $other->disableHideEmail;
        $this->whoCanAccess = match (true) {
            $this->whoCanAccess === null => $other->whoCanAccess,
            $other->whoCanAccess === null => $this->whoCanAccess,
            default => max($this->whoCanAccess, $other->whoCanAccess),
        };
        $this->deletionHours = match (true) {
            $this->deletionHours === null => $other->deletionHours,
            $other->deletionHours === null => $this->deletionHours,
            default => min($this->deletionHours, $other->deletionHours),
        };
        $this->allowedSendTypes = match (true) {
            $this->allowedSendTypes === null => $other->allowedSendTypes,
            $other->allowedSendTypes === null => $this->allowedSendTypes,
            default => array_values(array_intersect($this->allowedSendTypes, $other->allowedSendTypes)),
        };
    }

    /**
     * @param  list<string>  $domainLists
     *
     * @throws ApiError
     */
    private function checkSend(Send $send, array $domainLists): void
    {
        if ($this->disableSend) {
            throw ApiError::message('Due to an Enterprise Policy, you are only able to delete an existing Send.');
        }
        if ($this->disableHideEmail && $send->hide_email) {
            throw ApiError::message('Due to an Enterprise Policy, you are not allowed to hide your email address from recipients when creating or editing a Send.');
        }
        if ($this->whoCanAccess === self::ACCESS_PASSWORD && $send->password_hash === null) {
            throw ApiError::message('Due to an Enterprise policy your Sends must be protected by password');
        }
        // The stored protection counts, not the auth type: access is granted on it.
        if ($this->whoCanAccess === self::ACCESS_SPECIFIC_PEOPLE) {
            $emails = self::listEntries($send->emails ?? '');
            if ($emails === []) {
                throw ApiError::message('Due to an Enterprise policy your Sends must be protected by email verification');
            }
            foreach ($domainLists as $domains) {
                if (! self::allEmailsHaveAllowedDomains($emails, $domains)) {
                    throw ApiError::message('Due to an Enterprise policy your Sends must be protected by email verification '
                        ."and access granted only to the following domain(s): {$domains}");
                }
            }
        }
        if ($this->allowedSendTypes !== null && ! in_array($send->atype, $this->allowedSendTypes, true)) {
            $names = array_map(static fn (int $type): string => match ($type) {
                Send::TYPE_TEXT => 'Text',
                Send::TYPE_FILE => 'File',
                default => 'Unknown',
            }, $this->allowedSendTypes);
            throw ApiError::message('Due to an Enterprise policy your Sends must be of the following types: '.implode(', ', $names));
        }
        // Up to a minute of skew between the deletion and the creation date.
        if ($this->deletionHours !== null && $send->deletion_date > $send->creation_date->modify("+{$this->deletionHours} hours +1 minute")) {
            [$duration, $unit] = $this->deletionHours >= 24 ? [intdiv($this->deletionHours, 24), 'day'] : [$this->deletionHours, 'hour'];
            $plural = $duration > 1 ? 's' : '';
            throw ApiError::message("Due to an Enterprise policy your Sends must have deletion dates no more than {$duration} {$unit}{$plural} from their creation dates");
        }
    }

    /**
     * SendControlsPolicyData::parse: the data an organization saves.
     *
     * @throws ApiError
     */
    private static function parse(mixed $data): self
    {
        $controls = new self;
        try {
            foreach (self::fields($data, self::FIELDS) as $name => $value) {
                match ($name) {
                    'disableSend' => $controls->disableSend = self::bool($value),
                    'disableHideEmail' => $controls->disableHideEmail = self::bool($value),
                    'whoCanAccess' => $controls->whoCanAccess = $value === null ? null : self::int($value),
                    'allowedDomains' => $controls->allowedDomains = $value === null || is_string($value) ? $value : throw self::mismatch($value, 'a string'),
                    'deletionHours' => $controls->deletionHours = $value === null ? null : self::int($value),
                    'allowedSendTypes' => $controls->allowedSendTypes = match (true) {
                        $value === null => null,
                        is_array($value) => array_map(self::int(...), array_values($value)),
                        default => throw self::mismatch($value, 'a sequence'),
                    },
                };
            }
        } catch (UnexpectedValueException $e) {
            throw ApiError::message("Invalid Send controls policy data: {$e->getMessage()}");
        }

        if (! in_array($controls->whoCanAccess, [null, self::ACCESS_ANY, self::ACCESS_PASSWORD, self::ACCESS_SPECIFIC_PEOPLE], true)) {
            throw ApiError::message('Invalid Send controls access type');
        }
        if ($controls->allowedDomains !== null && $controls->whoCanAccess !== self::ACCESS_SPECIFIC_PEOPLE) {
            throw ApiError::message('Allowed domains can only be set when the required access type is set to specific people');
        }
        if ($controls->deletionHours !== null && $controls->deletionHours < 1) {
            throw ApiError::message('The maximum lifetime of a Send has to be at least one hour');
        }
        // Current clients may also list Item Sends (2), which cannot be created here.
        $types = $controls->allowedSendTypes;
        if ($types !== null && (array_diff($types, [Send::TYPE_TEXT, Send::TYPE_FILE, 2]) !== [] || array_intersect($types, [Send::TYPE_TEXT, Send::TYPE_FILE]) === [])) {
            throw ApiError::message('The allowed Send types have to include Text or File');
        }

        return $controls;
    }

    /**
     * OrgPolicy::send_controls_data: stored data was checked when it was
     * saved; what cannot be read blocks Sends instead of allowing them.
     */
    private static function ofPolicy(OrgPolicy $policy): self
    {
        [$ok, $data] = JsonValue::decode($policy->data);
        if ($ok) {
            try {
                return self::parse($data);
            } catch (ApiError) {
                // Blocked below.
            }
        }
        logger()->error("Invalid Send controls policy data, blocking Sends: {$policy->data}");
        $controls = new self;
        $controls->disableSend = true;

        return $controls;
    }

    /**
     * @return array<string, mixed>
     */
    private function toArray(): array
    {
        return [
            'disableSend' => $this->disableSend,
            'disableHideEmail' => $this->disableHideEmail,
            'whoCanAccess' => $this->whoCanAccess,
            'allowedDomains' => $this->allowedDomains,
            'deletionHours' => $this->deletionHours,
            'allowedSendTypes' => $this->allowedSendTypes,
        ];
    }

    /**
     * What the legacy policies say, as Send controls holds it. A disabled Send
     * Options policy counts as off, so that a later save of Send controls does
     * not switch its stored option back on.
     *
     * @param  iterable<OrgPolicy>  $policies
     * @return array{bool, bool} Whether Sends and hiding the email address are disabled
     */
    private static function legacyOptions(iterable $policies): array
    {
        $disableSend = $disableHideEmail = false;
        foreach ($policies as $policy) {
            $disableSend = $disableSend || ($policy->atype === OrgPolicy::TYPE_DISABLE_SEND && $policy->enabled);
            $disableHideEmail = $disableHideEmail || ($policy->atype === OrgPolicy::TYPE_SEND_OPTIONS && self::hideEmailDisabled($policy));
        }

        return [$disableSend, $disableHideEmail];
    }

    /**
     * Whether an enabled Send Options policy disables hiding the email address. Unreadable data does.
     */
    private static function hideEmailDisabled(OrgPolicy $policy): bool
    {
        if (! $policy->enabled) {
            return false;
        }
        [$ok, $data] = JsonValue::decode($policy->data);
        if ($ok) {
            try {
                return self::disablesHidingEmail($data);
            } catch (UnexpectedValueException) {
                // Disabled below.
            }
        }
        logger()->error("Failed to deserialize SendOptionsPolicyData: {$policy->data}");

        return true;
    }

    /**
     * SendOptionsPolicyData
     *
     * @throws UnexpectedValueException
     */
    private static function disablesHidingEmail(mixed $data): bool
    {
        $disabled = false;
        foreach (self::fields($data, ['disableHideEmail']) as $value) {
            $disabled = self::bool($value);
        }

        return $disabled;
    }

    /**
     * The entries of a comma-separated list, without blank ones.
     *
     * @return list<string>
     */
    private static function listEntries(string $list): array
    {
        $entries = array_map(static fn (string $entry): string => (string) preg_replace('/^\p{White_Space}+|\p{White_Space}+$/Du', '', $entry), explode(',', $list));

        return array_values(array_filter($entries, static fn (string $entry): bool => $entry !== ''));
    }

    /**
     * A DNS name with at least two labels, in ASCII. Public suffixes such as co.uk pass as well.
     */
    private static function normalizeDomain(string $domain): ?string
    {
        // Parsing the host would decode URL escapes; the policy expects a plain domain.
        if (preg_match('/[%\p{White_Space}\p{Cc}]/u', $domain) !== 0) {
            return null;
        }
        $host = HttpClient::validHost(str_ends_with($domain, '.') ? substr($domain, 0, -1) : $domain);

        return $host !== null && str_contains($host, '.') && ! str_starts_with($host, '[') && filter_var($host, FILTER_VALIDATE_IP) === false ? $host : null;
    }

    /**
     * @return list<string>
     *
     * @throws ApiError
     */
    private static function parseAllowedDomains(string $domains): array
    {
        return array_map(static fn (string $entry): string => self::normalizeDomain($entry)
            ?? throw ApiError::message('Invalid allowed Send domain: '.EscapeDebug::debug($entry).'. Specify a DNS name with at least two labels.'),
            self::listEntries($domains));
    }

    /**
     * Whether every recipient has an address in a domain of the list or below
     * it. An empty list restricts nothing.
     *
     * @param  list<string>  $emails
     *
     * @throws ApiError
     */
    private static function allEmailsHaveAllowedDomains(array $emails, string $domains): bool
    {
        $domains = self::parseAllowedDomains($domains);
        if ($domains === []) {
            return true;
        }
        foreach ($emails as $email) {
            $domain = self::emailDomain($email) ?? throw ApiError::message('Invalid email address format.');
            if (! array_any($domains, static fn (string $allowed): bool => $domain === $allowed || str_ends_with($domain, ".{$allowed}"))) {
                return false;
            }
        }

        return true;
    }

    /**
     * The domain of a bare address, in ASCII. Unlike upstream's parser this
     * takes no display name ("Kim <kim@example.com>"): the entry is compared
     * with what the recipient types, and mailed to, as a whole.
     */
    private static function emailDomain(string $email): ?string
    {
        $atom = "[A-Za-z0-9!#$%&'*+\\/=?^_`{|}~\\x{80}-\\x{10FFFF}-]+";
        if (preg_match("/^(?:{$atom}(?:\\.{$atom})*|\"(?:[^\"\\\\\\x00-\\x1F\\x7F]|\\\\[\\x21-\\x7E])*\")@([^@]*[^@.])$/Du", $email, $match) !== 1) {
            return null;
        }

        return self::normalizeDomain($match[1]);
    }

    /**
     * The fields of a struct with #[serde(default)] and PascalCase aliases, in
     * the order of their keys: null is no data, and like any derived struct, a
     * sequence holds the fields in order.
     *
     * @template T of string
     *
     * @param  non-empty-list<T>  $names
     * @return Generator<T, mixed>
     *
     * @throws UnexpectedValueException With serde_json's message
     */
    private static function fields(mixed $data, array $names): Generator
    {
        if ($data === null) {
            return;
        }
        if (is_array($data)) {
            foreach (array_values($data) as $index => $value) {
                yield $names[$index] ?? throw new UnexpectedValueException('invalid length '.count($data).', expected fewer elements in array') => $value;
            }

            return;
        }
        if (! $data instanceof stdClass) {
            throw self::mismatch($data, 'a struct');
        }

        $values = get_object_vars($data);
        ksort($values, SORT_STRING);
        $seen = [];
        foreach ($values as $key => $value) {
            $name = lcfirst((string) $key);
            if (! in_array($name, $names, true)) {
                continue;
            }
            if (isset($seen[$name])) {
                throw new UnexpectedValueException("duplicate field `{$name}`");
            }
            $seen[$name] = true;
            yield $name => $value;
        }
    }

    private static function bool(mixed $value): bool
    {
        return is_bool($value) ? $value : throw self::mismatch($value, 'a boolean');
    }

    /**
     * An i32.
     */
    private static function int(mixed $value): int
    {
        if (! is_int($value)) {
            throw self::mismatch($value, 'i32');
        }

        return $value >= -2_147_483_648 && $value <= 2_147_483_647 ? $value : throw new UnexpectedValueException("invalid value: integer `{$value}`, expected i32");
    }

    private static function mismatch(mixed $value, string $expected): UnexpectedValueException
    {
        $unexpected = match (true) {
            $value === null => 'null',
            is_bool($value) => 'boolean `'.($value ? 'true' : 'false').'`',
            is_int($value) => "integer `{$value}`",
            is_float($value) => 'floating point `'.Json::encode($value).'`',
            is_string($value) => 'string '.EscapeDebug::debug($value),
            is_array($value) => 'sequence',
            default => 'map',
        };

        return new UnexpectedValueException("invalid type: {$unexpected}, expected {$expected}");
    }
}
