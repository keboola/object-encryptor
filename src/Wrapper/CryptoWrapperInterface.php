<?php

declare(strict_types=1);

namespace Keboola\ObjectEncryptor\Wrapper;

use SensitiveParameter;

interface CryptoWrapperInterface
{
    /**
     * Return a prefix for the encrypted string identifying this wrapper.
     *  It is important that this prefix is different for each wrapper.
     */
    public static function getPrefix(): string;

    public function encrypt(#[SensitiveParameter] string $data): string;

    public function decrypt(#[SensitiveParameter] string $encryptedData): string;
}
