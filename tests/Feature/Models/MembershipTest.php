<?php

namespace Tests\Feature\Models;

use App\Http\ApiError;
use App\Models\CustomPermission;
use App\Models\Group;
use App\Models\GroupUser;
use App\Models\Membership;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Attributes\Parity;
use Tests\Concerns\BuildsOrganizations;
use Tests\Concerns\UsesVaultwardenDatabase;
use Tests\TestCase;

/**
 * The roles and permissions of members (src/db/models/organization.rs).
 */
class MembershipTest extends TestCase
{
    use BuildsOrganizations;
    use UsesVaultwardenDatabase;

    private const array LEGACY = [CustomPermission::CreateNewCollections, CustomPermission::EditAnyCollection, CustomPermission::DeleteAnyCollection];

    private const array ROLES = [Membership::TYPE_USER, Membership::TYPE_CUSTOM, Membership::TYPE_MANAGER, Membership::TYPE_ADMIN, Membership::TYPE_OWNER];

    public function test_roles_compare_by_authority(): void
    {
        foreach (self::ROLES as $own => $role) {
            foreach (self::ROLES as $others => $other) {
                $this->assertSame($own >= $others, Membership::typeAtLeast($role, $other), "{$role} {$other}");
                $member = self::unsaved($role);
                $this->assertSame($own < $others, $member->typeBelow($other), "{$role} {$other}");
            }
        }

        // An unknown stored role is below every other and passes no check.
        foreach ([-1, 5, 99] as $unknown) {
            foreach (self::ROLES as $role) {
                $this->assertFalse(Membership::typeAtLeast($unknown, $role));
                $this->assertTrue(self::unsaved($unknown)->typeBelow($role));
            }
            $this->assertFalse(self::unsaved($unknown)->hasFullAccess());
        }

        foreach (['0' => 0, 'Owner' => 0, '1' => 1, 'Admin' => 1, '2' => 2, 'User' => 2, '3' => 3, 'Manager' => 3, '4' => 4, 'Custom' => 4, '5' => null, 'custom' => null] as $name => $type) {
            $this->assertSame($type, Membership::typeFromString((string) $name));
        }
    }

    #[Parity('config:EXPERIMENTAL_CUSTOM_ROLES')]
    public function test_permissions_need_the_custom_role_the_setting_and_a_confirmed_membership(): void
    {
        foreach (['false', 'true'] as $setting) {
            $this->changeVaultwardenEnvironment(['EXPERIMENTAL_CUSTOM_ROLES' => $setting]);
            foreach ([...self::ROLES, -1, 99] as $role) {
                foreach ($role === Membership::TYPE_MANAGER ? [false, true] : [false] as $accessAll) {
                    foreach (CustomPermission::cases() as $permission) {
                        $member = self::unsaved($role, [$permission]);
                        $member->access_all = $accessAll;
                        $granted = $setting === 'true' && $role === Membership::TYPE_CUSTOM;
                        $this->assertSame($accessAll ? self::LEGACY : ($granted ? [$permission] : []), $member->shownCustomPermissions());

                        foreach ([-128, -127, -126, -1, 0, 1, 2] as $status) {
                            $member->status = $status;
                            $allowed = $granted && $status === Membership::STATUS_CONFIRMED;
                            $full = $status === Membership::STATUS_CONFIRMED && ($accessAll || in_array($role, Membership::ADMIN_TYPES, true));
                            $has = static fn (CustomPermission ...$any): bool => $full || ($allowed && in_array($permission, $any, true));
                            $message = "{$setting} {$role} {$status} {$permission->name}";

                            $this->assertSame($allowed, $member->hasCustomPermission($permission), $message);
                            $this->assertSame($full, $member->hasFullAccess(), $message);
                            $this->assertSame($has(CustomPermission::EditAnyCollection), $member->canEditAnyCollection(), $message);
                            $this->assertSame($has(CustomPermission::EditAnyCollection, CustomPermission::DeleteAnyCollection), $member->canViewAllCollections(), $message);
                            $this->assertSame($has(CustomPermission::EditAnyCollection, CustomPermission::DeleteAnyCollection, CustomPermission::ManageUsers),
                                $member->canViewAllCollectionAccessDetails(), $message);
                            $this->assertSame($has(CustomPermission::EditAnyCollection, CustomPermission::DeleteAnyCollection, CustomPermission::ManageGroups, CustomPermission::AccessImportExport),
                                $member->canListAllCollections(), $message);
                            $this->assertSame($has(CustomPermission::EditAnyCollection, CustomPermission::AccessImportExport, CustomPermission::AccessReports),
                                $member->canListAllCiphers(), $message);
                        }
                    }
                }
            }
        }
    }

    public function test_the_role_a_request_asks_for(): void
    {
        $custom = Membership::TYPE_CUSTOM;
        $manager = Membership::TYPE_MANAGER;
        $edit = [CustomPermission::EditAnyCollection];

        // Current role, its access to all, requested permissions; the role without and with Custom roles.
        foreach ([
            [null, false, [], $manager, $custom],
            [Membership::TYPE_USER, false, $edit, $manager, $custom],
            [Membership::TYPE_OWNER, false, [], $manager, $custom],
            [$manager, false, [], $manager, $manager],
            [$manager, true, array_reverse(self::LEGACY), $manager, $manager],
            [$manager, false, $edit, $manager, $custom],
            [$manager, true, [], $manager, $custom],
            [$manager, true, $edit, $manager, $custom],
            [$custom, false, [], $custom, $custom],
        ] as [$role, $accessAll, $permissions, $disabled, $enabled]) {
            $current = $role === null ? null : self::unsaved($role);
            if ($current !== null) {
                $current->access_all = $accessAll;
            }
            $this->assertSame($disabled, Membership::requestedType($custom, $current, null));
            $this->assertSame($enabled, Membership::requestedType($custom, $current, $permissions));
        }
        foreach ([Membership::TYPE_OWNER, Membership::TYPE_ADMIN, Membership::TYPE_USER, $manager] as $requested) {
            $this->assertSame($requested, Membership::requestedType($requested, self::unsaved($custom), null));
        }
    }

    public function test_requested_permissions_are_booleans(): void
    {
        $this->assertSame([], CustomPermission::requested(['manageUsers' => false, 'manageSso' => 'x']));
        foreach (CustomPermission::cases() as $permission) {
            $this->assertSame([$permission], CustomPermission::requested([$permission->jsonKey() => true]));
            foreach ([null, 'true', 1, [true]] as $malformed) {
                try {
                    CustomPermission::requested([$permission->jsonKey() => $malformed]);
                    $this->fail('Anything but a boolean is refused.');
                } catch (ApiError $error) {
                    $this->assertSame("The Custom role permission '{$permission->jsonKey()}' must be true or false", $error->getMessage());
                }
            }
        }
    }

    public function test_a_role_change_drops_what_the_old_role_carried(): void
    {
        foreach (self::ROLES as $from) {
            foreach (self::ROLES as $to) {
                $member = self::unsaved($from, CustomPermission::cases());
                $member->access_all = true;
                $member->setType($to);
                foreach (CustomPermission::cases() as $permission) {
                    $this->assertSame($from === $to, $member->getAttribute($permission->value), "{$from} {$to}");
                }
                $this->assertSame($to !== Membership::TYPE_CUSTOM, $member->access_all);
            }
        }
    }

    #[DataProvider('drivers')]
    public function test_memberships_are_stored_with_their_permissions(string $driver): void
    {
        $this->useDatabase($driver);
        $this->changeVaultwardenEnvironment(['EXPERIMENTAL_CUSTOM_ROLES' => 'true', 'ORG_GROUPS_ENABLED' => 'true']);
        $org = $this->organization();
        $member = $this->member($org, Membership::TYPE_CUSTOM, [CustomPermission::ManageUsers, CustomPermission::ManageResetPassword]);

        $stored = Membership::findByUuid($member->uuid);
        $this->assertSame([CustomPermission::ManageUsers, CustomPermission::ManageResetPassword], $stored?->shownCustomPermissions());
        $this->assertTrue($stored->hasCustomPermissionsOf($this->member($org, Membership::TYPE_CUSTOM, [CustomPermission::ManageUsers])));
        $this->assertFalse($stored->hasCustomPermissionsOf($this->member($org, Membership::TYPE_CUSTOM, [CustomPermission::ManageGroups])));

        $stored->access_all = true;
        try {
            $stored->save();
            $this->fail('A Custom role has no access to all collections.');
        } catch (ApiError $error) {
            $this->assertSame("A Custom role membership can't have access to all collections", $error->getMessage());
        }

        // A Manager only becomes a Custom member if that loses nothing.
        $manager = $this->member($org, Membership::TYPE_MANAGER, accessAll: true);
        $this->assertStringStartsWith('This Manager has access to all collections', (string) $manager->customRoleConversionLoss(self::LEGACY));
        $this->assertNull($manager->customRoleConversionLoss([CustomPermission::EditAnyCollection]));
        $manager->access_all = false;
        $this->assertNull($manager->customRoleConversionLoss([]));
        $group = Group::new($org, 'All', true, null);
        $group->save();
        (new GroupUser($group->uuid, $manager->uuid))->save();
        $this->assertStringStartsWith('This Manager manages every collection through a group', (string) $manager->customRoleConversionLoss([]));
        $this->assertNull($manager->customRoleConversionLoss([CustomPermission::EditAnyCollection]));
    }

    /**
     * @param  list<CustomPermission>  $permissions
     */
    private static function unsaved(int $type, array $permissions = []): Membership
    {
        $member = Membership::new('user', 'org', null);
        $member->atype = $type;
        $member->status = Membership::STATUS_CONFIRMED;
        $member->setCustomPermissions($permissions);

        return $member;
    }
}
