<?php

declare(strict_types=1);

namespace Keboola\ObjectEncryptor\Wrapper;

use Defuse\Crypto\Exception\CryptoException;
use RuntimeException;
use Throwable;

/**
 * @internal
 */
class PreviousException
{
    public static function withoutValues(Throwable $e): Throwable
    {
        // Stack frames of the encryption library hold the processed values, only a description is safe to chain.
        if ($e instanceof CryptoException) {
            return new RuntimeException(sprintf('%s: %s', get_class($e), $e->getMessage()), (int) $e->getCode());
        }
        return $e;
    }
}
