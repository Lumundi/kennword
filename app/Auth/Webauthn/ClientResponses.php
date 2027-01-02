<?php

namespace App\Auth\Webauthn;

use App\Http\Data\Fields;
use App\Http\HttpStatus;
use stdClass;

/**
 * What the clients pass on from the authenticator, as Vaultwarden's copies
 * of webauthn-rs' structs read it (src/api/core/two_factor/webauthn.rs).
 */
final class ClientResponses
{
    /**
     * RegisterPublicKeyCredentialCopy
     *
     * @return array{attestationObject: string, clientDataJson: string}
     *
     * @throws HttpStatus
     */
    public static function attestation(Fields $device): array
    {
        $device->string('id');
        self::binary($device, 'rawId');
        $response = $device->object('response');
        $attestationObject = self::binary($response, 'AttestationObject', 'attestationObject');
        $clientDataJson = self::binary($response, 'clientDataJson', 'clientDataJSON');
        $device->string('type');

        return ['attestationObject' => $attestationObject, 'clientDataJson' => $clientDataJson];
    }

    /**
     * PublicKeyCredentialCopy, from decoded JSON; null when it is not of that form.
     *
     * @return array{rawId: string, authenticatorData: string, clientDataJson: string, signature: string, userHandle: ?string, appid: ?bool}|null
     */
    public static function assertion(mixed $value): ?array
    {
        $response = $value instanceof stdClass ? ($value->response ?? null) : null;
        if (! $value instanceof stdClass || ! $response instanceof stdClass || ! is_string($value->id ?? null) || ! is_string($value->type ?? null)
            || (property_exists($response, 'clientDataJson') && property_exists($response, 'clientDataJSON'))) {
            return null;
        }
        // Left out, they count as empty.
        $extensions = property_exists($value, 'extensions') ? $value->extensions : new stdClass;
        if (! $extensions instanceof stdClass) {
            return null;
        }

        $appid = $extensions->appid ?? null;
        $rawId = Base64UrlSafe::decodeRequest($value->rawId ?? null);
        $authenticatorData = Base64UrlSafe::decodeRequest($response->authenticatorData ?? null);
        $clientDataJson = Base64UrlSafe::decodeRequest($response->clientDataJson ?? $response->clientDataJSON ?? null);
        $signature = Base64UrlSafe::decodeRequest($response->signature ?? null);
        $userHandle = Base64UrlSafe::decodeRequest($response->userHandle ?? null);
        if ($rawId === null || $authenticatorData === null || $clientDataJson === null || $signature === null
            || ($userHandle === null && ($response->userHandle ?? null) !== null) || ($appid !== null && ! is_bool($appid))) {
            return null;
        }

        return ['rawId' => $rawId, 'authenticatorData' => $authenticatorData, 'clientDataJson' => $clientDataJson, 'signature' => $signature,
            'userHandle' => $userHandle, 'appid' => $appid];
    }

    /**
     * Anything but base64url fails like serde (422).
     *
     * @throws HttpStatus
     */
    private static function binary(Fields $fields, string $name, string ...$aliases): string
    {
        return Base64UrlSafe::decodeRequest($fields->value($name, ...$aliases)) ?? throw new HttpStatus(422, "Field `{$name}` must be base64.");
    }
}
