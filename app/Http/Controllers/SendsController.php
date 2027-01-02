<?php

namespace App\Http\Controllers;

use App\Auth\ClientIp;
use App\Auth\Headers;
use App\Auth\Jwt;
use App\Auth\JwtIssuer;
use App\Auth\SendHeaders;
use App\Config\Config;
use App\Http\ApiError;
use App\Http\Data\Body;
use App\Http\Data\NumberOrString;
use App\Http\Data\Query;
use App\Http\Data\SendData;
use App\Http\Data\UploadData;
use App\Http\EmptyResponse;
use App\Http\FileResponse;
use App\Http\HttpStatus;
use App\Http\Json;
use App\Models\Attachment;
use App\Models\Device;
use App\Models\DeviceType;
use App\Models\Event;
use App\Models\Send;
use App\Models\SendControls;
use App\Notifications\Notify;
use App\Support\CheckedInt;
use App\Support\Dates;
use App\Support\EscapeDebug;
use App\Support\JsonValue;
use App\Support\UpdateType;
use App\Support\Uuid;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use stdClass;

/**
 * src/api/core/sends.rs
 */
final readonly class SendsController
{
    private const string NOT_FOUND = 'Resource not found.';

    private const string INACCESSIBLE = 'Send does not exist or is no longer available';

    public function __construct(
        private Config $config,
        private Jwt $jwt,
        private Notify $nt,
    ) {}

    /**
     * ANON_PUSH_DEVICE: the acting device of anonymous Send accesses.
     */
    private static function anonPushDevice(): Device
    {
        $device = Device::new('00000000-0000-0000-0000-000000000000', '00000000-0000-0000-0000-000000000000', '', 14);
        $device->push_uuid = '00000000-0000-0000-0000-000000000000';
        $device->refresh_token = '';

        return $device;
    }

    /**
     * GET /api/sends
     */
    public function getSends(Headers $headers): Response
    {
        $sends = Send::findByUser($headers->user->uuid)->map(static fn (Send $send): array => $send->toApi())->all();

        return Json::response(Json::sorted(['data' => array_values($sends), 'object' => 'list', 'continuationToken' => null]));
    }

    /**
     * GET /api/sends/{send_id}
     */
    public function getSend(Headers $headers, Request $request, string $sendId): Response
    {
        $send = Send::findByUuidAndUser(Uuid::parameter($request, $sendId), $headers->user->uuid)
            ?? throw ApiError::message(self::NOT_FOUND, 404, 'Invalid send uuid or does not belong to user');

        return Json::response($send->toApi());
    }

    /**
     * POST /api/sends: a text Send; files go through /api/sends/file/v2.
     */
    public function postSend(Headers $headers, Request $request): Response
    {
        $data = SendData::fromFields(Body::json($request));
        if ($data->type === Send::TYPE_FILE) {
            throw ApiError::message('File sends should use /api/sends/file/v2');
        }

        $send = $this->createSend($data, $headers->user->uuid);
        $this->enforceSendPolicy($send, $headers);
        $send->save();
        $this->nt->sendSendUpdate(UpdateType::SyncSendCreate, $send, $send->updateUsersRevision(), $headers->device);
        self::logEvent($send->createdEventType(), $send, $headers);

        return Json::response($send->toApi());
    }

    /**
     * POST /api/sends/file/v2: the record of a file Send, and where to upload the file.
     */
    public function postSendFileV2(Headers $headers, Request $request): Response
    {
        $data = SendData::fromFields(Body::json($request));
        if ($data->type !== Send::TYPE_FILE) {
            throw ApiError::message('Send content is not a file');
        }

        $fileLength = $data->fileLength === null ? throw ApiError::message('Invalid send length') : NumberOrString::intoI64($data->fileLength);
        if ($fileLength < 0) {
            throw ApiError::message("Send size can't be negative");
        }

        $limitKb = $this->config->optionalInt('user_send_limit');
        if ($limitKb === 0) {
            throw ApiError::message('File uploads are disabled');
        }
        if ($limitKb === null) {
            $sizeLimit = CiphersController::SIZE_525_MB;
        } else {
            $used = Send::sizeByUser($headers->user->uuid) ?? throw ApiError::message('Existing sends overflow');
            $left = CheckedInt::mul($limitKb, 1024);
            $left = ($left === null ? null : CheckedInt::sub($left, $used)) ?? throw ApiError::message('Send size overflow');
            if ($left <= 0) {
                throw ApiError::message('Send storage limit reached! Delete some sends to free up space');
            }
            $sizeLimit = min($left, CiphersController::SIZE_525_MB);
        }
        if ($fileLength > $sizeLimit) {
            throw ApiError::message('Send storage limit exceeded with this file');
        }

        $send = $this->createSend($data, $headers->user->uuid);
        $this->enforceSendPolicy($send, $headers);

        $fileId = Send::generateFileId();
        [, $fileData] = JsonValue::decode($send->data);
        if (! $fileData instanceof stdClass) {
            throw ApiError::message('Invalid Send file data');
        }
        $fileData = [...(array) JsonValue::toArrays($fileData), 'id' => $fileId, 'size' => $fileLength, 'sizeName' => Attachment::displaySize($fileLength)];
        $send->data = Json::encode(Json::sorted($fileData));
        $send->save();
        // Not again when the file is uploaded.
        self::logEvent($send->createdEventType(), $send, $headers);

        return Json::response(Json::sorted([
            // FileUploadType::Direct: to this server, not to Azure.
            'fileUploadType' => 0,
            'object' => 'send-fileUpload',
            'url' => "/sends/{$send->uuid}/file/{$fileId}",
            'sendResponse' => $send->toApi(),
        ]));
    }

    /**
     * POST /api/sends/{send_id}/file/{file_id}: the file of a file Send, once.
     */
    public function postSendFileV2Data(Request $request, string $sendId, string $fileId): EmptyResponse
    {
        UploadData::requireMultipart($request);
        $headers = app(Headers::class);
        $sendId = Uuid::parameter($request, $sendId);
        $fileId = Uuid::idParameter($request, $fileId);
        $data = UploadData::fromRequest($request);

        $send = Send::findByUuidAndUser($sendId, $headers->user->uuid)
            ?? throw ApiError::message(self::NOT_FOUND, 404, 'Invalid send uuid or does not belong to user.');
        if ($send->atype !== Send::TYPE_FILE) {
            throw ApiError::message('Send is not a file type send.');
        }
        $this->enforceSendPolicy($send, $headers);

        $sendFile = self::sendFileData($send) ?? throw ApiError::message('Unable to decode send data as json.');

        // The CLI may send the bare file name.
        $rawName = $data->rawName();
        if ($rawName === null) {
            throw ApiError::message('Send file name does not match or is not provided.');
        }
        if ($rawName !== $sendFile['fileName'] && ! ($headers->device->isCli() && str_ends_with($sendFile['fileName'], $rawName))) {
            throw ApiError::message('Send file name does not match.', logMessage: "Expected file name '".EscapeDebug::of($sendFile['fileName'])."' got '".EscapeDebug::of($rawName)."'");
        }

        if ($fileId !== $sendFile['id']) {
            throw ApiError::message('Send file does not match send data.', logMessage: "Expected id {$sendFile['id']} got {$fileId}");
        }

        // Checked first, so that another upload cannot delete a Send whose file was uploaded.
        $path = Send::filePath($sendId, $fileId);
        if (file_exists($path)) {
            throw ApiError::message('File has already been uploaded.');
        }

        // A file of another size than announced deletes its Send.
        $size = $data->size();
        if ($size !== $sendFile['size']) {
            $send->deleteSend();
            $this->nt->sendSendUpdate(UpdateType::SyncSendDelete, $send, $send->updateUsersRevision(), $headers->device);
            self::logEvent(Event::SEND_DELETED_FILE, $send, $headers);

            throw ApiError::message('Send file size does not match.', logMessage: "Expected a file size of {$sendFile['size']} got {$size}");
        }

        $data->store($path);

        $this->nt->sendSendUpdate(UpdateType::SyncSendCreate, $send, $send->updateUsersRevision(), $headers->device);

        return new EmptyResponse;
    }

    /**
     * POST /api/sends/access: a text Send for whoever holds its access token.
     * File Sends count and log their access at the download.
     */
    public function postAccess(SendHeaders $sendHeaders, Request $request): Response
    {
        $send = Send::findByUuid($sendHeaders->sendId) ?? throw ApiError::message(self::INACCESSIBLE, 404);
        if (! $send->isAccessible()) {
            throw ApiError::message(self::INACCESSIBLE, 404);
        }
        if ($send->atype === Send::TYPE_TEXT) {
            if (! $send->registerAccess()) {
                throw ApiError::message(self::INACCESSIBLE, 404);
            }
            $this->logAccess(Event::SEND_ACCESSED_TEXT, $send, $request);
        }

        $this->nt->sendSendUpdate(UpdateType::SyncSendUpdate, $send, $send->updateUsersRevision(), self::anonPushDevice());

        return Json::response($send->toApiAccess());
    }

    /**
     * POST /api/sends/access/file/{file_id}: the download URL of a file Send.
     */
    public function postAccessFile(SendHeaders $sendHeaders, Request $request, string $fileId): Response
    {
        $host = Headers::host($request, $this->config);
        $fileId = Uuid::idParameter($request, $fileId);

        $send = Send::findByUuid($sendHeaders->sendId) ?? throw ApiError::message(self::INACCESSIBLE, 404);
        if (! $send->isAccessible()) {
            throw ApiError::message(self::INACCESSIBLE, 404);
        }
        if ($send->atype !== Send::TYPE_FILE) {
            throw ApiError::message('Send is not a file type send.');
        }
        if ((self::sendFileData($send)['id'] ?? null) !== $fileId) {
            throw ApiError::message(self::INACCESSIBLE, 404);
        }
        if (! $send->registerAccess()) {
            throw ApiError::message(self::INACCESSIBLE, 404);
        }

        $this->nt->sendSendUpdate(UpdateType::SyncSendUpdate, $send, $send->updateUsersRevision(), self::anonPushDevice());

        $now = Dates::now()->getTimestamp();
        $token = $this->jwt->encode([
            'nbf' => $now,
            'exp' => $now + 120,
            'iss' => $this->jwt->issuer(JwtIssuer::Send),
            'sub' => "{$send->uuid}/{$fileId}",
        ]);
        // Like upstream, with the link and not when the file is downloaded with it.
        $this->logAccess(Event::SEND_ACCESSED_FILE, $send, $request);

        return Json::response(Json::sorted([
            'object' => 'send-fileDownload',
            'id' => $fileId,
            'url' => "{$host}/api/sends/{$send->uuid}/{$fileId}?t={$token}",
        ]));
    }

    /**
     * GET /api/sends/{send_id}/{file_id}?t=: the file, for the holder of the
     * download token. Anything else is a 404.
     */
    public function downloadSend(Request $request, string $sendId, string $fileId): FileResponse
    {
        $sendId = Uuid::parameter($request, $sendId);
        $fileId = Uuid::idParameter($request, $fileId);
        // Without a token the request forwards to the web vault's catch-all.
        $token = Query::first($request, 't') ?? throw new HttpStatus(404, 'No token.');

        try {
            $claims = $this->jwt->decode($token, JwtIssuer::Send);
        } catch (ApiError) {
            throw new HttpStatus(404, 'Invalid token.');
        }
        if (($claims['sub'] ?? null) !== "{$sendId}/{$fileId}") {
            throw new HttpStatus(404, 'The token is for another file.');
        }

        // Unlike Vaultwarden, the Send has to be accessible still: a token does not outlive disabling, expiry or
        // deletion of its Send by up to two minutes. Its holder may still use it again until it expires.
        if (Send::findByUuid($sendId)?->isAccessible() !== true) {
            throw new HttpStatus(404, 'The Send is not accessible.');
        }

        $path = Send::filePath($sendId, $fileId);
        if (! is_file($path)) {
            throw new HttpStatus(404, 'No such file.');
        }

        return new FileResponse($path);
    }

    /**
     * PUT /api/sends/{send_id}
     */
    public function putSend(Headers $headers, Request $request, string $sendId): Response
    {
        $sendId = Uuid::parameter($request, $sendId);
        $data = SendData::fromFields(Body::json($request));
        $this->checkMailForEmails($data);

        $send = Send::findByUuidAndUser($sendId, $headers->user->uuid)
            ?? throw ApiError::message(self::NOT_FOUND, 404, 'Send send_id is invalid or does not belong to user');

        $this->updateSendFromData($send, $data, $headers);
        self::logEvent($send->eventType(Event::SEND_EDITED_TEXT, Event::SEND_EDITED_FILE), $send, $headers);

        return Json::response($send->toApi());
    }

    /**
     * DELETE /api/sends/{send_id}: deleting stays allowed under the policies.
     */
    public function deleteSend(Headers $headers, Request $request, string $sendId): EmptyResponse
    {
        $send = Send::findByUuidAndUser(Uuid::parameter($request, $sendId), $headers->user->uuid)
            ?? throw ApiError::message(self::NOT_FOUND, 404, 'Invalid send uuid, or does not belong to user');

        $send->deleteSend();
        $this->nt->sendSendUpdate(UpdateType::SyncSendDelete, $send, $send->updateUsersRevision(), $headers->device);
        self::logEvent($send->eventType(Event::SEND_DELETED_TEXT, Event::SEND_DELETED_FILE), $send, $headers);

        return new EmptyResponse;
    }

    /**
     * PUT /api/sends/{send_id}/remove-password
     */
    public function putRemovePassword(Headers $headers, Request $request, string $sendId): Response
    {
        $sendId = Uuid::parameter($request, $sendId);

        $send = Send::findByUuidAndUser($sendId, $headers->user->uuid)
            ?? throw ApiError::message(self::NOT_FOUND, 404, 'Invalid send uuid, or does not belong to user');

        $send->setPassword(null);
        $send->emails = null;
        $send->auth_type = Send::AUTH_NONE;
        $this->enforceSendPolicy($send, $headers);
        $send->save();
        $this->nt->sendSendUpdate(UpdateType::SyncSendUpdate, $send, $send->updateUsersRevision(), $headers->device);
        self::logEvent($send->eventType(Event::SEND_EDITED_TEXT, Event::SEND_EDITED_FILE), $send, $headers);

        return Json::response($send->toApi());
    }

    /**
     * sends::create_send
     *
     * @throws ApiError
     */
    private function createSend(SendData $data, string $userUuid): Send
    {
        $value = $data->type === Send::TYPE_TEXT ? $data->text : $data->file;
        $stored = self::storedData($value) ?? throw ApiError::message('Send data not provided');

        self::checkDeletionDate($data);
        $this->checkMailForEmails($data);

        $send = Send::new($userUuid, $data->type, $data->name, $stored, $data->key, $data->deletionDate, $data->authType);
        $send->setEmails($data->emails);
        $send->notes = $data->notes;
        $send->max_access_count = $data->maxAccessCount === null ? null : NumberOrString::intoI32($data->maxAccessCount);
        $send->expiration_date = $data->expirationDate;
        $send->disabled = $data->disabled;
        $send->hide_email = $data->hideEmail ?? false;
        $send->setPassword($data->password);

        return $send;
    }

    /**
     * sends::update_send_from_data. The data of a file Send cannot change.
     *
     * @throws ApiError
     */
    private function updateSendFromData(Send $send, SendData $data, Headers $headers): void
    {
        if ($send->user_uuid !== $headers->user->uuid) {
            throw ApiError::message('Send is not owned by user');
        }
        if ($send->atype !== $data->type) {
            throw ApiError::message("Sends can't change type");
        }
        self::checkDeletionDate($data);

        if ($data->type === Send::TYPE_TEXT) {
            $send->data = self::storedData($data->text) ?? throw ApiError::message('Send data not provided');
        }

        $send->name = $data->name;
        $send->akey = $data->key;
        $send->deletion_date = $data->deletionDate;
        $send->notes = $data->notes;
        $send->max_access_count = $data->maxAccessCount === null ? null : NumberOrString::intoI32($data->maxAccessCount);
        $send->expiration_date = $data->expirationDate;
        $send->hide_email = $data->hideEmail ?? false;
        $send->disabled = $data->disabled;

        $send->auth_type = $data->authType;
        $send->setEmails($data->authType === Send::AUTH_EMAIL ? $data->emails : null);
        if ($data->authType !== Send::AUTH_PASSWORD) {
            $send->setPassword(null);
        } elseif ($data->password !== null) {
            $send->setPassword($data->password);
        } elseif ($send->password_hash === null) {
            // Without a stored or a new password, saving it would open the Send to everyone.
            throw ApiError::message('A password is required');
        }

        $this->enforceSendPolicy($send, $headers);
        $send->save();
        $this->nt->sendSendUpdate(UpdateType::SyncSendUpdate, $send, $send->updateUsersRevision(), $headers->device);
    }

    /**
     * Without its 'response' key, as serde_json writes it; null without data.
     */
    private static function storedData(mixed $value): ?string
    {
        if ($value === null) {
            return null;
        }
        if (is_array($value) && ! array_is_list($value)) {
            unset($value['response']);
        }

        return Json::encode(Json::sorted($value));
    }

    /**
     * @throws ApiError
     */
    private static function checkDeletionDate(SendData $data): void
    {
        if ($data->deletionDate > Dates::now()->modify('+31 days')) {
            throw ApiError::message('You cannot have a Send with a deletion date that far into the future. Adjust the Deletion Date to a value less than 31 days from now and try again.');
        }
    }

    /**
     * SendFileData: the id, size and name of the file in the Send's data.
     *
     * @return array{id: string, size: int<0, max>, fileName: string}|null
     */
    private static function sendFileData(Send $send): ?array
    {
        [$ok, $data] = JsonValue::decode($send->data);
        if (! $ok || ! $data instanceof stdClass) {
            return null;
        }
        $id = $data->id ?? null;
        $size = $data->size ?? null;
        $fileName = $data->fileName ?? null;

        return is_string($id) && is_int($size) && $size >= 0 && is_string($fileName)
            ? ['id' => $id, 'size' => $size, 'fileName' => $fileName]
            : null;
    }

    /**
     * Codes need a mail server.
     *
     * @throws ApiError
     */
    private function checkMailForEmails(SendData $data): void
    {
        if ($data->emails !== null && ! $this->config->mailEnabled()) {
            throw ApiError::message('Email are disabled, cannot send verification code');
        }
    }

    /**
     * Checks the Send as it would be saved against SENDS_ALLOWED and the Send
     * policies. Deleting a Send is always allowed.
     *
     * @throws ApiError
     */
    private function enforceSendPolicy(Send $send, Headers $headers): void
    {
        if (! $this->config->bool('sends_allowed')) {
            throw ApiError::message('Due to an Enterprise Policy, you are only able to delete an existing Send.');
        }
        SendControls::check($headers->user->uuid, $send);
    }

    private static function logEvent(int $type, Send $send, Headers $headers): void
    {
        Event::logSend($type, $send, $headers->device->atype, $headers->ip);
    }

    /**
     * The access of someone without an account, by their Device-Type (an
     * unknown browser when missing or no number) and address.
     */
    private function logAccess(int $type, Send $send, Request $request): void
    {
        $deviceType = CheckedInt::parseI32((string) $request->headers->get('Device-Type')) ?? DeviceType::UnknownBrowser->value;
        Event::logSend($type, $send, $deviceType, ClientIp::resolve($request, $this->config));
    }
}
