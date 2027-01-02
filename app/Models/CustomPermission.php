<?php

namespace App\Models;

use App\Http\ApiError;

/**
 * The permissions of the Custom role (CustomPermission in
 * src/db/models/organization.rs), by the column of users_organizations that
 * stores them. Each is enforced on every endpoint it opens; one added later
 * belongs here only once that holds for it, too.
 */
enum CustomPermission: string
{
    case ManageUsers = 'manage_users';
    case ManageGroups = 'manage_groups';
    case ManagePolicies = 'manage_policies';
    case CreateNewCollections = 'create_new_collections';
    case EditAnyCollection = 'edit_any_collection';
    case DeleteAnyCollection = 'delete_any_collection';
    case AccessEventLogs = 'access_event_logs';
    case AccessImportExport = 'access_import_export';
    case AccessReports = 'access_reports';
    case ManageResetPassword = 'manage_reset_password';

    /**
     * The key in the `permissions` object of the clients: manageUsers, ...
     */
    public function jsonKey(): string
    {
        return lcfirst($this->name);
    }

    /**
     * CustomPermission::requested: what an invitation or edit grants a Custom
     * member. It replaces the member's permissions, so anything but a boolean
     * is refused instead of taking one away. Permissions that Vaultwarden does
     * not know at all, like manageSso, are ignored.
     *
     * @param  array<string, mixed>  $permissions
     * @return list<self>
     *
     * @throws ApiError
     */
    public static function requested(array $permissions): array
    {
        $granted = [];
        foreach (self::cases() as $permission) {
            $key = $permission->jsonKey();
            $value = array_key_exists($key, $permissions) ? $permissions[$key] : false;
            if (! is_bool($value)) {
                throw ApiError::message("The Custom role permission '{$key}' must be true or false");
            }
            if ($value) {
                $granted[] = $permission;
            }
        }

        return $granted;
    }
}
