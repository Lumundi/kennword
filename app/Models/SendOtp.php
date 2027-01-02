<?php

namespace App\Models;

use App\Http\ApiError;
use App\Models\Casts\NaiveDateTime;
use App\Support\Dates;
use DateTimeImmutable;
use Illuminate\Database\QueryException;

/**
 * The code a recipient of a Send with email verification got last
 * (SendOTP in src/db/models/send.rs), valid for five minutes.
 *
 * @property string $send_uuid
 * @property string $email
 * @property string $code
 * @property DateTimeImmutable $creation_date
 * @property DateTimeImmutable $revision_date
 * @property DateTimeImmutable $expiration_date
 */
final class SendOtp extends Model
{
    protected $table = 'sends_otp';

    // The key is (send_uuid, email); rows are never saved through Eloquent.
    protected $primaryKey = 'send_uuid';

    protected function casts(): array
    {
        return [
            'creation_date' => NaiveDateTime::class,
            'revision_date' => NaiveDateTime::class,
            'expiration_date' => NaiveDateTime::class,
        ];
    }

    public static function new(string $sendUuid, string $email, string $code): self
    {
        $now = Dates::now();
        $otp = new self;
        $otp->setRawAttributes(['send_uuid' => $sendUuid, 'email' => mb_strtolower($email), 'code' => $code]);
        $otp->creation_date = $now;
        $otp->revision_date = $now;
        $otp->expiration_date = $now->modify('+5 minutes');

        return $otp;
    }

    public static function findBySendAndEmail(string $sendUuid, string $email): ?self
    {
        return self::query()->where('send_uuid', $sendUuid)->where('email', mb_strtolower($email))->first();
    }

    /**
     * A new code replaces the one before it.
     *
     * @throws ApiError
     */
    public function store(): void
    {
        $this->revision_date = Dates::now();
        try {
            self::query()->upsert([$this->getAttributes()], ['send_uuid', 'email'], ['code', 'expiration_date', 'revision_date']);
        } catch (QueryException) {
            throw ApiError::message('Error saving send_otp');
        }
    }

    /**
     * Uses the code up. Of two requests with the same code, only one gets through.
     *
     * @throws ApiError
     */
    public function consume(): void
    {
        try {
            $deleted = self::query()->where('send_uuid', $this->send_uuid)->where('email', $this->email)->where('code', $this->code)->delete();
        } catch (QueryException) {
            throw ApiError::message('Error deleting send_otp');
        }
        if ($deleted === 0) {
            throw ApiError::message('Send OTP already used');
        }
    }

    /**
     * @throws ApiError
     */
    public static function deleteExpired(): void
    {
        try {
            self::query()->where('expiration_date', '<', NaiveDateTime::format(Dates::now()))->delete();
        } catch (QueryException) {
            throw ApiError::message('Error deleting expired Sends OTP');
        }
    }
}
