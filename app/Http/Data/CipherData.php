<?php

namespace App\Http\Data;

use App\Http\ApiError;
use App\Http\HttpStatus;
use App\Models\Cipher;
use App\Models\User;
use App\Support\JsonValue;

/**
 * CipherData in src/api/core/ciphers.rs.
 */
final class CipherData
{
    /**
     * Bitwarden's limit for a blob.
     */
    private const int MAX_DATA_LENGTH = 500_000;

    /**
     * @param  array<string, mixed>  $typeData  The JSON of each type key that was given (login, card, ...)
     * @param  array<string, array{fileName: string, key: string}>|null  $attachments2
     * @param  ?string  $name  Missing on a blob-encrypted cipher, whose name is inside the blob
     * @param  ?string  $data  The sealed blob of a V2 account's cipher, which replaces name, notes, fields and type data
     */
    public function __construct(
        public ?string $id,
        public ?string $folderId,
        public ?string $organizationId,
        public ?string $key,
        public ?string $encryptedFor,
        public ?string $encryptedByKeyId,
        public int $type,
        public ?string $name,
        public ?string $notes,
        public mixed $fields,
        public array $typeData,
        public ?string $data,
        public ?bool $favorite,
        public ?int $reprompt,
        public mixed $passwordHistory,
        public ?array $attachments2,
        public ?string $lastKnownRevisionDate,
        public ?string $archivedDate,
    ) {}

    /**
     * @throws HttpStatus
     */
    public static function fromFields(Fields $fields): self
    {
        $typeData = [];
        foreach (['login', 'secureNote', 'card', 'identity', 'sshKey', 'bankAccount', 'driversLicense', 'passport'] as $key) {
            $value = $fields->value($key);
            if ($value !== null) {
                $typeData[$key] = JsonValue::toArrays($value);
            }
        }

        $attachments2 = null;
        $attachments = $fields->optionalObject('attachments2');
        if ($attachments !== null) {
            $attachments2 = [];
            $raw = $fields->value('attachments2');
            foreach (array_keys(is_object($raw) ? get_object_vars($raw) : []) as $id) {
                $attachment = $attachments->object((string) $id);
                $attachments2[(string) $id] = ['fileName' => $attachment->string('fileName'), 'key' => $attachment->string('key')];
            }
        }
        $fields->value('attachments');

        return new self(
            id: $fields->optionalString('id', 'Id'),
            folderId: $fields->optionalNonEmptyString('folderId'),
            organizationId: $fields->optionalString('organizationId', 'organizationID'),
            key: $fields->optionalString('key'),
            encryptedFor: $fields->optionalString('encryptedFor'),
            encryptedByKeyId: KeyId::optional($fields, 'encryptedByKeyId'),
            type: $fields->int('type'),
            name: $fields->optionalString('name'),
            notes: $fields->optionalString('notes'),
            fields: JsonValue::toArrays($fields->value('fields')),
            typeData: $typeData,
            data: $fields->optionalString('data'),
            favorite: $fields->optionalBool('favorite'),
            reprompt: $fields->optionalInt('reprompt'),
            passwordHistory: JsonValue::toArrays($fields->value('passwordHistory')),
            attachments2: $attachments2,
            lastKnownRevisionDate: $fields->optionalString('lastKnownRevisionDate'),
            archivedDate: $fields->optionalString('archivedDate'),
        );
    }

    /**
     * Whether `data` is a blob rather than the per-type fields.
     */
    public function isBlob(): bool
    {
        return $this->data !== null && Cipher::isDataBlobEncrypted($this->data);
    }

    /**
     * CipherData::validate_type_data: a known type, and its data unless it is a blob.
     *
     * @return ?string The error
     */
    public function typeDataError(bool $isBlob): ?string
    {
        $key = Cipher::TYPE_KEYS[$this->type] ?? null;

        return match (true) {
            $key === null => 'Invalid type',
            ! $isBlob && ! array_key_exists($key, $this->typeData) => 'Data missing',
            default => null,
        };
    }

    /**
     * CipherData::validate_content: the size of `data`, and a name unless it
     * is a blob, which carries the name inside.
     *
     * @return array{string, string}|null The field and its error
     */
    public function contentError(bool $isBlob): ?array
    {
        return match (true) {
            $this->data !== null && strlen($this->data) > self::MAX_DATA_LENGTH => ['Data', 'The field Data must be a string with a maximum length of '.self::MAX_DATA_LENGTH.'.'],
            ! $isBlob && ModelRules::isBlank($this->name) => ['Name', 'The Name field is required.'],
            default => null,
        };
    }

    /**
     * Both checks, as saving makes them.
     *
     * @throws ApiError
     */
    public function validate(): void
    {
        $isBlob = $this->isBlob();
        $error = $this->contentError($isBlob)[1] ?? $this->typeDataError($isBlob);
        if ($error !== null) {
            throw ApiError::message($error);
        }
    }

    /**
     * validate_encrypted_for_user: only checked when the client sends the field.
     *
     * @throws ApiError
     */
    public function checkEncryptedFor(string $userUuid): void
    {
        if ($this->encryptedFor !== null && $this->encryptedFor !== $userUuid) {
            throw ApiError::message('Cipher was not encrypted for the current user. Please try again.');
        }
    }

    /**
     * validate_encrypted_by_user: as above, and the key id of a personal
     * cipher must be the user's, when both are known.
     *
     * @throws ApiError
     */
    public function checkEncryptedBy(User $user, bool $isOrgCipher): void
    {
        $this->checkEncryptedFor($user->uuid);
        if (! $isOrgCipher && $this->encryptedByKeyId !== null && $user->key_id !== null && $this->encryptedByKeyId !== $user->key_id) {
            throw ApiError::message('Cipher was not encrypted with the current user key. Please try again.');
        }
    }
}
