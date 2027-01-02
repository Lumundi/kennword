<?php

namespace App\Models;

/**
 * Which access a cipher operation is authorized with (CipherAccessScope in
 * src/db/models/cipher.rs).
 *
 * The administrative cipher routes (/ciphers/{id}/admin and friends) share
 * their code with the routes of the vault, so each states its access. They
 * differ for a Custom member with Edit any collection, who reaches every
 * cipher of the organization on the administrative routes only, and for the
 * items that are only in a member's My Items, which members with authority
 * over the whole organization reach there, never in their vault.
 */
enum CipherAccessScope
{
    case User;
    case OrganizationAdmin;

    /**
     * Whether the member reaches every cipher of its organization with this access.
     */
    public function reachesAllCiphers(Membership $member): bool
    {
        return $this === self::User ? $member->hasFullAccess() : $member->canEditAnyCollection();
    }

    /**
     * What an attachment upload asks for with `adminRequest`. The client
     * picks it, so it grants nothing by itself.
     */
    public static function requested(?bool $adminRequest): self
    {
        return $adminRequest === true ? self::OrganizationAdmin : self::User;
    }

    /**
     * For a route that does not tell which one it is, from the member's own membership.
     */
    public static function forMember(?Membership $member): self
    {
        return $member?->canEditAnyCollection() === true ? self::OrganizationAdmin : self::User;
    }
}
