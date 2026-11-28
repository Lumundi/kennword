<?php

namespace App\Support;

/**
 * Files that hold secrets (the key that signs every token, config.json, the
 * SQLite database and its backups) are created readable and writable by
 * their owner only, whatever the umask. Existing files keep their mode.
 */
final class PrivateFile
{
    public const int MODE = 0600;

    /**
     * Creates the file with the contents unless it exists. False when it
     * existed already, or could not be created or written (then it is gone).
     * The file is locked while it is written, so that replaceEmpty() waits
     * for its contents. A symbolic link counts as existing, also one that
     * leads nowhere: PHP would create the file it points to.
     */
    public static function create(string $path, string $contents = ''): bool
    {
        clearstatcache(true, $path);
        if (is_link($path)) {
            return false;
        }
        $handle = @fopen($path, 'x');
        if ($handle === false) {
            return false;
        }
        // A link put there in the meantime: nothing is written to where it leads.
        if (! self::isNamedBy($handle, $path)) {
            fclose($handle);

            return false;
        }
        @flock($handle, LOCK_EX);
        // Before anything is written, so the contents are never readable by others.
        @chmod($path, self::MODE);
        $written = @fwrite($handle, $contents) === strlen($contents) && @fflush($handle);
        fclose($handle);
        if (! $written) {
            @unlink($path);
        }

        return $written;
    }

    /**
     * Replaces an empty file with one that holds the contents, in one step,
     * as create() would have made it. A file that create() is still writing
     * is waited for and kept, and of several callers that find the same
     * empty file, the first replaces it and the others find it replaced.
     * True when this call replaced it.
     */
    public static function replaceEmpty(string $path, string $contents): bool
    {
        $handle = @fopen($path, 'r');
        if ($handle === false) {
            return false;
        }

        try {
            if (! @flock($handle, LOCK_EX)) {
                return false;
            }
            $locked = fstat($handle);
            if ($locked === false || $locked['size'] !== 0 || ! self::isNamedBy($handle, $path)) {
                return false;
            }

            $temporary = $path.'.'.bin2hex(random_bytes(8)).'.tmp';
            if (! self::create($temporary, $contents)) {
                return false;
            }
            if (! @rename($temporary, $path)) {
                @unlink($temporary);

                return false;
            }

            return true;
        } finally {
            fclose($handle);
        }
    }

    /**
     * Whether the path names the open file itself, not a link to it or a
     * file that took its place. Yes where PHP cannot tell, as on Windows.
     *
     * @param  resource  $handle
     */
    private static function isNamedBy($handle, string $path): bool
    {
        if (DIRECTORY_SEPARATOR !== '/') {
            return true;
        }
        clearstatcache(true, $path);
        $open = fstat($handle);
        $named = @lstat($path);

        return $open !== false && $named !== false && $open['ino'] === $named['ino'] && $open['dev'] === $named['dev'];
    }

    /**
     * Whether users other than the owner may read or write the file.
     * False where PHP cannot tell, as on Windows.
     */
    public static function isOpen(string $path): bool
    {
        $mode = @fileperms($path);

        return DIRECTORY_SEPARATOR === '/' && $mode !== false && ($mode & 0077) !== 0;
    }
}
