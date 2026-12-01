<?php

declare(strict_types=1);

namespace Keboola\ObjectEncryptor\Wrapper;

use Aws\Exception\AwsException;
use Defuse\Crypto\Exception\CryptoException;
use Google\ApiCore\ApiException;
use GuzzleHttp\Exception\ConnectException;
use Keboola\AzureKeyVaultClient\Exception\ClientException;
use Keboola\AzureKeyVaultClient\Exception\InvalidResponseException;
use Keboola\ObjectEncryptor\Exception\ApplicationException;
use Keboola\ObjectEncryptor\Exception\UserException;
use RuntimeException;
use SensitiveParameter;
use Throwable;

/**
 * @internal
 */
class PreviousException
{
    /**
     * Never chain a foreign exception, its message and stack frames may hold the processed values.
     */
    public static function withoutValues(#[SensitiveParameter] Throwable $e): Throwable
    {
        if (self::isOwn($e)) {
            return $e;
        }
        $description = get_class($e);
        if (self::hasSafeMessage($e)) {
            $description .= ': ' . $e->getMessage();
        }
        return new RuntimeException($description, (int) $e->getCode());
    }

    public static function messageWithoutValues(#[SensitiveParameter] Throwable $e): string
    {
        return self::isOwn($e) || self::hasSafeMessage($e) ? $e->getMessage() : get_class($e);
    }

    private static function isOwn(#[SensitiveParameter] Throwable $e): bool
    {
        return $e instanceof ApplicationException || $e instanceof UserException;
    }

    // Add a class only if none of its messages can contain a processed value, a key or a credential.
    private static function hasSafeMessage(#[SensitiveParameter] Throwable $e): bool
    {
        return $e instanceof ApiException
            || $e instanceof AwsException
            || ($e instanceof ClientException && !$e instanceof InvalidResponseException)
            || $e instanceof CryptoException
            || $e instanceof ConnectException;
    }
}
