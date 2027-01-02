<?php

namespace App\Models;

use App\Config\Config;
use App\Http\ApiError;
use App\Http\Controllers\TwoFactor\EmailController;
use App\Http\Json;
use App\Mail\Mail;
use App\Support\Dates;
use App\Support\JsonValue;
use App\Support\Random;
use DateTimeImmutable;
use Illuminate\Database\Eloquent\Collection;
use Illuminate\Database\Query\JoinClause;
use Illuminate\Database\QueryException;

/**
 * An organization policy (src/db/models/org_policy.rs). An organization has
 * at most one of each type.
 *
 * @property string $uuid
 * @property string $org_uuid
 * @property int $atype
 * @property bool $enabled
 * @property string $data
 * @property ?DateTimeImmutable $revision_date
 */
final class OrgPolicy extends Model
{
    public const int TYPE_TWO_FACTOR_AUTHENTICATION = 0;

    public const int TYPE_MASTER_PASSWORD = 1;

    public const int TYPE_PASSWORD_GENERATOR = 2;

    public const int TYPE_SINGLE_ORG = 3;

    public const int TYPE_PERSONAL_OWNERSHIP = 5;

    public const int TYPE_DISABLE_SEND = 6;

    public const int TYPE_SEND_OPTIONS = 7;

    public const int TYPE_RESET_PASSWORD = 8;

    public const int TYPE_SEND_CONTROLS = 21;

    public const int TYPE_FILL_ASSIST = 22;

    /**
     * OrgPolicyType: the types Vaultwarden supports.
     */
    public const array TYPES = [0, 1, 2, 3, 5, 6, 7, 8, 14, 15, 16, 17, 20, 21, 22, 23];

    protected $table = 'org_policies';

    protected $primaryKey = 'uuid';

    protected function casts(): array
    {
        return [
            'atype' => 'integer',
            'enabled' => 'boolean',
            'revision_date' => Casts\NaiveDateTime::class,
        ];
    }

    public static function new(string $orgUuid, int $type, bool $enabled, string $data): self
    {
        $policy = new self([
            'uuid' => Random::uuid(),
            'org_uuid' => $orgUuid,
            'atype' => $type,
            'enabled' => $enabled,
            'data' => $data,
            'revision_date' => null,
        ]);
        $policy->revision_date = Dates::now();

        return $policy;
    }

    /**
     * Upstream's REPLACE INTO: another policy of the type goes.
     *
     * @param  array<string, mixed>  $options
     *
     * @throws ApiError
     */
    public function save(array $options = []): bool
    {
        $this->revision_date = Dates::now();
        try {
            self::query()->where('org_uuid', $this->org_uuid)->where('atype', $this->atype)->where('uuid', '!=', $this->uuid)->delete();
        } catch (QueryException) {
            throw ApiError::message('Error saving org_policy');
        }
        $this->upsertRow(['uuid'], 'Error saving org_policy');

        return true;
    }

    /**
     * @return Collection<int, self>
     */
    public static function findByOrg(string $orgUuid): Collection
    {
        return self::query()->where('org_uuid', $orgUuid)->get();
    }

    /**
     * @throws ApiError
     */
    public static function deleteAllByOrganization(string $orgUuid): void
    {
        try {
            self::query()->where('org_uuid', $orgUuid)->delete();
        } catch (QueryException) {
            throw ApiError::message('Error deleting org_policy');
        }
    }

    /**
     * Whether an enabled policy binds the user: a confirmed member below admin.
     */
    public static function isApplicableToUser(string $userUuid, int $policyType, ?string $excludeOrgUuid = null): bool
    {
        foreach (self::findAcceptedAndConfirmedByUserAndActivePolicy($userUuid, $policyType) as $policy) {
            if ($excludeOrgUuid !== null && $policy->org_uuid === $excludeOrgUuid) {
                continue;
            }

            $member = Membership::query()->where('user_uuid', $userUuid)->where('org_uuid', $policy->org_uuid)
                ->where('status', Membership::STATUS_CONFIRMED)->first();
            if ($member !== null && $member->typeBelow(Membership::TYPE_ADMIN)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Enabled policies of a type in organizations the user accepted or is confirmed in.
     *
     * @return Collection<int, self>
     */
    public static function findAcceptedAndConfirmedByUserAndActivePolicy(string $userUuid, int $policyType): Collection
    {
        return self::query()
            ->select('org_policies.*')
            ->join('users_organizations', function (JoinClause $join) use ($userUuid): void {
                $join->on('users_organizations.org_uuid', '=', 'org_policies.org_uuid')
                    ->where('users_organizations.user_uuid', '=', $userUuid);
            })
            ->whereIn('users_organizations.status', [Membership::STATUS_ACCEPTED, Membership::STATUS_CONFIRMED])
            ->where('org_policies.atype', $policyType)
            ->where('org_policies.enabled', true)
            ->get();
    }

    /**
     * OrgPolicy::to_json
     *
     * @return array<string, mixed>
     */
    public function toApi(): array
    {
        [$ok, $data] = JsonValue::decode($this->data);
        $policy = [
            'id' => $this->uuid,
            'organizationId' => $this->org_uuid,
            'type' => $this->atype,
            'data' => $ok ? JsonValue::toArrays($data) : null,
            'enabled' => $this->enabled,
            'revisionDate' => $this->revision_date === null ? null : Dates::format($this->revision_date),
            'object' => 'policy',
        ];
        // Like upstream, the reset password policy may always be toggled.
        if ($this->atype === self::TYPE_RESET_PASSWORD) {
            $policy['canToggleState'] = true;
        }

        return Json::sorted($policy);
    }

    public static function findByOrgAndType(string $orgUuid, int $policyType): ?self
    {
        return self::query()->where('org_uuid', $orgUuid)->where('atype', $policyType)->first();
    }

    /**
     * Policies of organizations the user is confirmed in, enabled or not.
     *
     * @return Collection<int, self>
     */
    public static function findConfirmedByUser(string $userUuid): Collection
    {
        return self::ofMemberships($userUuid, [Membership::STATUS_CONFIRMED]);
    }

    /**
     * @return Collection<int, self>
     */
    public static function findAcceptedAndConfirmedByUser(string $userUuid): Collection
    {
        return self::ofMemberships($userUuid, [Membership::STATUS_ACCEPTED, Membership::STATUS_CONFIRMED]);
    }

    /**
     * OrgPolicy::check_user_allowed: the single organization policy of
     * another organization binds its users and managers whatever their role
     * here. Users and managers of this one may have to use two-factor login,
     * and its own single organization policy keeps them out of others.
     *
     * @param  'join'|'confirm'|'restore'|'modify'  $action
     *
     * @throws ApiError
     */
    public static function checkUserAllowed(Membership $member, string $action): void
    {
        // Revoked members and those who have not accepted yet are checked when they join.
        if ($member->status <= Membership::STATUS_INVITED) {
            return;
        }

        if (self::isApplicableToUser($member->user_uuid, self::TYPE_SINGLE_ORG, $member->org_uuid)) {
            throw ApiError::message("Cannot {$action} because another organization policy forbids it (membership {$member->uuid})");
        }

        if (! $member->typeBelow(Membership::TYPE_ADMIN)) {
            return;
        }

        $twoFactor = self::findByOrgAndType($member->org_uuid, self::TYPE_TWO_FACTOR_AUTHENTICATION);
        if ($twoFactor !== null && $twoFactor->enabled && TwoFactor::findByUser($member->user_uuid)->isEmpty()) {
            if (! app(Config::class)->bool('email_2fa_auto_fallback')) {
                throw ApiError::message("Cannot {$action} because 2FA is required (membership {$member->uuid})");
            }
            EmailController::findAndActivateEmail2fa($member->user_uuid);
        }

        // Like Bitwarden, joining, confirming and restoring count memberships revoked elsewhere too. Bitwarden does
        // not check a modification at all, so that only counts the active ones.
        $count = $action === 'modify' ? Membership::countAcceptedAndConfirmedByUser(...) : Membership::countAcceptedConfirmedOrRevokedByUser(...);
        if (self::findByOrgAndType($member->org_uuid, self::TYPE_SINGLE_ORG)?->enabled === true && $count($member->user_uuid, $member->org_uuid) > 0) {
            throw ApiError::message("Cannot {$action} because the organization policy forbids being part of other organization (membership {$member->uuid})");
        }
    }

    /**
     * OrgPolicy::is_personal_ownership_enforced_for: whether the personal
     * ownership policy (Bitwarden's organization data ownership) of the
     * member's organization applies to it: not to owners, admins and members
     * who are not confirmed.
     */
    public static function isPersonalOwnershipEnforcedFor(Membership $member): bool
    {
        return $member->status === Membership::STATUS_CONFIRMED && $member->typeBelow(Membership::TYPE_ADMIN)
            && self::findByOrgAndType($member->org_uuid, self::TYPE_PERSONAL_OWNERSHIP)?->enabled === true;
    }

    /**
     * two_factor::enforce_2fa_policy: a user without two-factor login is
     * revoked from organizations below admin that require it. Once the last
     * method is removed ($acceptedToo), that includes organizations the user
     * only accepted; at a login it does not, as an accepted member still has
     * to set up a method before being confirmed.
     *
     * @throws ApiError
     */
    public static function enforceTwoFactorForUser(User $user, string $actUserUuid, int $deviceType, string $ip, bool $acceptedToo): void
    {
        foreach (Membership::findByUserAndPolicy($user->uuid, self::TYPE_TWO_FACTOR_AUTHENTICATION) as $member) {
            if (! $member->typeBelow(Membership::TYPE_ADMIN) || (! $acceptedToo && $member->status !== Membership::STATUS_CONFIRMED)) {
                continue;
            }
            $org = Organization::findByUuid($member->org_uuid) ?? throw new \LogicException("Organization {$member->org_uuid} is missing");
            self::revokeWithoutTwoFactor($member, $user, $org, $actUserUuid, $deviceType, $ip);
        }
    }

    /**
     * two_factor::enforce_2fa_policy_for_org: accepted and confirmed members
     * below admin without two-factor login are revoked, except whoever
     * enables the policy.
     *
     * @throws ApiError
     */
    public static function enforceTwoFactorForOrg(string $orgUuid, string $actUserUuid, int $deviceType, string $ip): void
    {
        $org = Organization::findByUuid($orgUuid) ?? throw new \LogicException("Organization {$orgUuid} is missing");
        foreach (Membership::findByOrg($orgUuid) as $member) {
            if (! in_array($member->status, [Membership::STATUS_ACCEPTED, Membership::STATUS_CONFIRMED], true)
                || ! $member->typeBelow(Membership::TYPE_ADMIN) || $member->user_uuid === $actUserUuid
                || TwoFactor::findByUser($member->user_uuid)->isNotEmpty()) {
                continue;
            }
            $user = User::findByUuid($member->user_uuid) ?? throw new \LogicException("User {$member->user_uuid} is missing");
            self::revokeWithoutTwoFactor($member, $user, $org, $actUserUuid, $deviceType, $ip);
        }
    }

    /**
     * The mail comes last, and failing to send it changes nothing: a broken
     * mail server must not keep members in who lost their access.
     *
     * @throws ApiError
     */
    private static function revokeWithoutTwoFactor(Membership $member, User $user, Organization $org, string $actUserUuid, int $deviceType, string $ip): void
    {
        $member->revoke();
        $member->save();
        Event::log(Event::ORGANIZATION_USER_REVOKED_TWO_FACTOR_NON_COMPLIANCE, $member->uuid, $member->org_uuid, $actUserUuid, $deviceType, $ip);

        if (app(Config::class)->mailEnabled()) {
            try {
                Mail::send2faRemovedFromOrg($user->email, $org->name);
            } catch (ApiError $error) {
                logger()->error("Error sending the 2FA policy removal email: {$error->debugText()}");
            }
        }
    }

    /**
     * @param  list<int>  $statuses
     * @return Collection<int, self>
     */
    private static function ofMemberships(string $userUuid, array $statuses): Collection
    {
        return self::query()
            ->select('org_policies.*')
            ->join('users_organizations', function (JoinClause $join) use ($userUuid): void {
                $join->on('users_organizations.org_uuid', '=', 'org_policies.org_uuid')
                    ->where('users_organizations.user_uuid', '=', $userUuid);
            })
            ->whereIn('users_organizations.status', $statuses)
            ->get();
    }
}
