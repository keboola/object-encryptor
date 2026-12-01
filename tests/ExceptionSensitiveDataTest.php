<?php

declare(strict_types=1);

namespace Keboola\ObjectEncryptor\Tests;

use Aws\Kms\KmsClient;
use Defuse\Crypto\Exception\EnvironmentIsBrokenException;
use Defuse\Crypto\Key;
use Google\Cloud\Kms\V1\DecryptResponse;
use Google\Cloud\Kms\V1\KeyManagementServiceClient;
use JsonException;
use Keboola\AzureKeyVaultClient\Client;
use Keboola\AzureKeyVaultClient\Exception\ClientException;
use Keboola\AzureKeyVaultClient\Exception\InvalidResponseException;
use Keboola\AzureKeyVaultClient\Responses\SecretBundle;
use Keboola\ObjectEncryptor\EncryptorOptions;
use Keboola\ObjectEncryptor\Exception\ApplicationException;
use Keboola\ObjectEncryptor\Exception\UserException;
use Keboola\ObjectEncryptor\ObjectEncryptor;
use Keboola\ObjectEncryptor\RegexHelper;
use Keboola\ObjectEncryptor\Wrapper\GenericAKVWrapper;
use Keboola\ObjectEncryptor\Wrapper\GenericGKMSWrapper;
use Keboola\ObjectEncryptor\Wrapper\GenericKMSWrapper;
use PHPUnit\Framework\TestCase;
use ReflectionClass;
use ReflectionProperty;
use RuntimeException;
use SensitiveParameter;
use Throwable;

/**
 * Runs offline, all cloud clients are either mocked or never reached.
 */
class ExceptionSensitiveDataTest extends TestCase
{
    // Never pass the canary as an argument of a test method, it would show up in the stack trace.
    private const CANARY = 'CANARY-s3cr3t-9f2c41';

    private string|false $ignoreArgs;
    private string|false $paramMaxLength;

    protected function setUp(): void
    {
        parent::setUp();
        // Capture complete stack trace arguments, so that __toString() exposes anything it can.
        $this->ignoreArgs = ini_set('zend.exception_ignore_args', '0');
        $this->paramMaxLength = ini_set('zend.exception_string_param_max_len', '1000000');
        self::assertNotFalse($this->ignoreArgs);
        self::assertNotFalse($this->paramMaxLength);
    }

    protected function tearDown(): void
    {
        ini_set('zend.exception_ignore_args', (string) $this->ignoreArgs);
        ini_set('zend.exception_string_param_max_len', (string) $this->paramMaxLength);
        parent::tearDown();
    }

    public function testDecryptPlaintext(): void
    {
        $encryptor = $this->getKmsEncryptor();

        $e = $this->catchException(
            fn() => $encryptor->decryptForConfiguration(self::CANARY, 'component', 'project', 'configuration'),
        );

        self::assertSame(UserException::class, get_class($e));
        self::assertSame('Value is not an encrypted value.', $e->getMessage());
        self::assertSame(0, $e->getCode());
        $this->assertCanaryAbsent($e);
    }

    public function testDecryptPlaintextInArray(): void
    {
        $encryptor = $this->getKmsEncryptor();

        $e = $this->catchException(
            fn() => $encryptor->decryptGeneric(['key' => ['#password' => self::CANARY]]),
        );

        self::assertSame(UserException::class, get_class($e));
        self::assertSame('Invalid cipher text for key #password Value is not an encrypted value.', $e->getMessage());
        $this->assertCanaryAbsent($e);
    }

    public function testDecryptPlaintextInObject(): void
    {
        $encryptor = $this->getKmsEncryptor();

        $e = $this->catchException(
            fn() => $encryptor->decryptGeneric((object) ['#password' => self::CANARY]),
        );

        self::assertSame('Invalid cipher text for key #password Value is not an encrypted value.', $e->getMessage());
        $this->assertCanaryAbsent($e);
    }

    public function testDecryptCipherWithoutMatchingWrapper(): void
    {
        $encryptor = $this->getKmsEncryptor();

        $e = $this->catchException(
            fn() => $encryptor->decryptGeneric('KBC::ProjectSecure::' . self::CANARY),
        );

        self::assertSame(UserException::class, get_class($e));
        self::assertSame('Value with prefix "KBC::ProjectSecure::" is not an encrypted value.', $e->getMessage());
        $this->assertCanaryAbsent($e);
    }

    public function testDecryptBrokenCipher(): void
    {
        $encryptor = $this->getKmsEncryptor();

        $e = $this->catchException(
            fn() => $encryptor->decryptGeneric(['#password' => 'KBC::Secure::' . self::CANARY]),
        );

        self::assertSame(UserException::class, get_class($e));
        self::assertSame(
            'Invalid cipher text for key #password Value with prefix "KBC::Secure::" is not an encrypted value.',
            $e->getMessage(),
        );
        self::assertInstanceOf(UserException::class, $e->getPrevious());
        $this->assertCanaryAbsent($e);
    }

    public function testDecryptNonStringValue(): void
    {
        $encryptor = $this->getKmsEncryptor();

        $e = $this->catchException(
            // @phpstan-ignore-next-line
            fn() => $encryptor->decryptGeneric(7391824655),
        );

        self::assertStringNotContainsString('7391824655', (string) $e);
    }

    public function testEncryptFailure(): void
    {
        $kmsClient = $this->getMockBuilder(KmsClient::class)
            ->disableOriginalConstructor()
            ->addMethods(['generateDataKey'])
            ->getMock();
        $kmsClient->method('generateDataKey')->willThrowException(new RuntimeException('KMS is down'));
        $encryptor = $this->getKmsEncryptor();
        $property = new ReflectionProperty(ObjectEncryptor::class, 'kmsClient');
        $property->setValue($encryptor, $kmsClient);

        $e = $this->catchException(
            fn() => $encryptor->encryptGeneric(['#password' => self::CANARY]),
        );

        self::assertSame(ApplicationException::class, get_class($e));
        self::assertSame('Encryption failed: Ciphering failed: Failed to obtain encryption key.', $e->getMessage());
        $this->assertCanaryAbsent($e);
    }

    public function testGkmsWrapperEncryptFailure(): void
    {
        $client = $this->createMock(KeyManagementServiceClient::class);
        $client->method('encrypt')->willThrowException(new RuntimeException('GKMS is down'));
        $wrapper = new GenericGKMSWrapper(
            $client,
            new EncryptorOptions(stackId: 'stack', gkmsKeyId: 'key', backoffMaxTries: 1),
        );

        $e = $this->catchException(fn() => $wrapper->encrypt(self::CANARY));

        self::assertSame('Ciphering failed: ' . RuntimeException::class, $e->getMessage());
        $this->assertCanaryAbsent($e);
    }

    /**
     * Key Vault echoes the stored secret back, and the client puts the whole response
     * into the message of the exception it throws when the response is incomplete.
     */
    public function testAkvWrapperEncryptInvalidResponse(): void
    {
        $client = $this->createMock(Client::class);
        $client->method('setSecret')->willReturnCallback(
            fn() => new SecretBundle(['value' => self::CANARY]),
        );
        $wrapper = $this->getAkvWrapper($client);

        $e = $this->catchException(fn() => $wrapper->encrypt('secret'));

        self::assertSame(ApplicationException::class, get_class($e));
        self::assertSame('Ciphering failed: ' . InvalidResponseException::class, $e->getMessage());
        self::assertSame(0, $e->getCode());
        $this->assertCanaryAbsent($e);
    }

    public function testAkvWrapperDecryptInvalidResponse(): void
    {
        $client = $this->createMock(Client::class);
        $client->method('getSecret')->willReturnCallback(
            fn() => new SecretBundle(['value' => self::CANARY]),
        );
        $wrapper = $this->getAkvWrapper($client);
        $cipher = base64_encode((string) gzcompress(serialize([2 => 'payload', 3 => 'name', 4 => 'version'])));

        $e = $this->catchException(fn() => $wrapper->decrypt($cipher));

        self::assertSame(ApplicationException::class, get_class($e));
        self::assertSame('Deciphering failed.', $e->getMessage());
        self::assertSame(0, $e->getCode());
        $this->assertCanaryAbsent($e);
    }

    public function testAkvWrapperEncryptUnparsableResponse(): void
    {
        $client = $this->createMock(Client::class);
        $client->method('setSecret')->willReturnCallback(fn() => $this->failToParseResponse());
        $wrapper = $this->getAkvWrapper($client);

        $e = $this->catchException(fn() => $wrapper->encrypt('secret'));

        self::assertSame(ApplicationException::class, get_class($e));
        self::assertSame('Ciphering failed: Control character error, possibly incorrectly encoded', $e->getMessage());
        self::assertSame(JSON_ERROR_CTRL_CHAR, $e->getCode());
        $this->assertCanaryAbsent($e);
    }

    public function testAkvWrapperDecryptUnparsableResponse(): void
    {
        $client = $this->createMock(Client::class);
        $client->method('getSecret')->willReturnCallback(fn() => $this->failToParseResponse());
        $wrapper = $this->getAkvWrapper($client);

        $e = $this->catchException(fn() => $wrapper->decrypt($this->getAkvCipher('payload')));

        self::assertSame(ApplicationException::class, get_class($e));
        self::assertSame('Deciphering failed.', $e->getMessage());
        self::assertSame(JSON_ERROR_CTRL_CHAR, $e->getCode());
        $this->assertCanaryAbsent($e);
    }

    public function testKmsWrapperDecryptCorruptedPayload(): void
    {
        $kmsClient = $this->getMockBuilder(KmsClient::class)
            ->disableOriginalConstructor()
            ->addMethods(['decrypt'])
            ->getMock();
        $kmsClient->method('decrypt')->willReturn(['Plaintext' => random_bytes(32)]);
        $wrapper = new GenericKMSWrapper(
            $kmsClient,
            new EncryptorOptions(stackId: 'stack', kmsKeyId: 'key', kmsRegion: 'region', backoffMaxTries: 1),
        );
        $cipher = base64_encode((string) gzcompress(serialize([self::CANARY, 'encrypted key'])));

        $e = $this->catchException(fn() => $wrapper->decrypt($cipher));

        self::assertSame(UserException::class, get_class($e));
        self::assertSame('Deciphering failed.', $e->getMessage());
        $this->assertCanaryAbsent($e);
        $this->assertDefuseFailureDescribed($e);
    }

    public function testGkmsWrapperDecryptCorruptedPayload(): void
    {
        $client = $this->createMock(KeyManagementServiceClient::class);
        $client->method('decrypt')->willReturn(
            new DecryptResponse(['plaintext' => Key::createNewRandomKey()->saveToAsciiSafeString()]),
        );
        $wrapper = new GenericGKMSWrapper(
            $client,
            new EncryptorOptions(stackId: 'stack', gkmsKeyId: 'key', backoffMaxTries: 1),
        );
        $cipher = base64_encode((string) gzcompress(serialize([0 => 'encrypted key', 1 => self::CANARY])));

        $e = $this->catchException(fn() => $wrapper->decrypt($cipher));

        self::assertSame(ApplicationException::class, get_class($e));
        self::assertSame('Deciphering failed.', $e->getMessage());
        $this->assertCanaryAbsent($e);
        $this->assertDefuseFailureDescribed($e);
    }

    public function testAkvWrapperDecryptCorruptedPayload(): void
    {
        $context = base64_encode((string) gzcompress(serialize([
            0 => [],
            1 => Key::createNewRandomKey()->saveToAsciiSafeString(),
        ])));
        $client = $this->createMock(Client::class);
        $client->method('getSecret')->willReturn(new SecretBundle([
            'id' => 'https://test.vault.azure.net/secrets/name/version',
            'attributes' => [],
            'value' => $context,
        ]));
        $wrapper = $this->getAkvWrapper($client);

        $e = $this->catchException(fn() => $wrapper->decrypt($this->getAkvCipher(self::CANARY)));

        self::assertSame(ApplicationException::class, get_class($e));
        self::assertSame('Deciphering failed.', $e->getMessage());
        $this->assertCanaryAbsent($e);
        $this->assertDefuseFailureDescribed($e);
    }

    public function testAkvWrapperEncryptCryptoFailure(): void
    {
        $client = $this->createMock(Client::class);
        $client->method('setSecret')->willReturnCallback(fn() => $this->failToEncrypt(self::CANARY));
        $wrapper = $this->getAkvWrapper($client);

        $e = $this->catchException(fn() => $wrapper->encrypt('secret'));

        self::assertSame('Ciphering failed: broken environment', $e->getMessage());
        $this->assertCanaryAbsent($e);
        $this->assertDefuseFailureDescribed($e);
    }

    public function testGkmsWrapperEncryptCryptoFailure(): void
    {
        $client = $this->createMock(KeyManagementServiceClient::class);
        $client->method('encrypt')->willReturnCallback(fn() => $this->failToEncrypt(self::CANARY));
        $wrapper = new GenericGKMSWrapper(
            $client,
            new EncryptorOptions(stackId: 'stack', gkmsKeyId: 'key', backoffMaxTries: 1),
        );

        $e = $this->catchException(fn() => $wrapper->encrypt('secret'));

        self::assertSame('Ciphering failed: broken environment', $e->getMessage());
        $this->assertCanaryAbsent($e);
        $this->assertDefuseFailureDescribed($e);
    }

    /**
     * @dataProvider sensitiveClassProvider
     * @param class-string $className
     */
    public function testSecretParametersAreRedactedFromStackTraces(string $className): void
    {
        $unprotected = [];
        foreach ((new ReflectionClass($className))->getMethods() as $method) {
            foreach ($method->getParameters() as $parameter) {
                if ($method->getName() === 'setMetadataValue') {
                    continue;
                }
                if (in_array($parameter->getName(), ['data', 'value', 'encryptedData', 'wrappers', 'wrapper'], true)
                    && !$parameter->getAttributes(SensitiveParameter::class)
                ) {
                    $unprotected[] = sprintf('%s($%s)', $method->getName(), $parameter->getName());
                }
            }
        }

        // GKMS encode() receives only ciphertext structures and metadata.
        if ($className === GenericGKMSWrapper::class) {
            $unprotected = array_values(array_diff($unprotected, ['encode($data)']));
        }

        self::assertSame([], $unprotected);
    }

    public function sensitiveClassProvider(): iterable
    {
        yield 'encryptor' => [ObjectEncryptor::class];
        yield 'regex helper' => [RegexHelper::class];
        yield 'KMS wrapper' => [GenericKMSWrapper::class];
        yield 'AKV wrapper' => [GenericAKVWrapper::class];
        yield 'GKMS wrapper' => [GenericGKMSWrapper::class];
    }

    private function getKmsEncryptor(): ObjectEncryptor
    {
        return new ObjectEncryptor(new EncryptorOptions(
            stackId: 'stack',
            kmsKeyId: 'key',
            kmsRegion: 'eu-central-1',
            backoffMaxTries: 1,
        ));
    }

    private function getAkvWrapper(Client $client): GenericAKVWrapper
    {
        $wrapper = $this->getMockBuilder(GenericAKVWrapper::class)
            ->setConstructorArgs([
                new EncryptorOptions(stackId: 'stack', akvUrl: 'https://test.vault.azure.net'),
            ])
            ->onlyMethods(['getClient'])
            ->getMock();
        $wrapper->method('getClient')->willReturn($client);
        return $wrapper;
    }

    private function getAkvCipher(string $payload): string
    {
        return base64_encode((string) gzcompress(serialize([2 => $payload, 3 => 'name', 4 => 'version'])));
    }

    // The same way the Key Vault client fails on a truncated response.
    private function failToParseResponse(): never
    {
        try {
            json_decode('{"value":"' . self::CANARY, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new ClientException($e->getMessage(), $e->getCode(), $e);
        }
        self::fail('Parsing was expected to fail.');
    }

    // Stands for a library frame which does not redact its arguments.
    private function failToEncrypt(string $plaintext): never
    {
        throw new EnvironmentIsBrokenException('broken environment');
    }

    private function assertDefuseFailureDescribed(Throwable $e): void
    {
        $previous = $e->getPrevious();
        self::assertNotNull($previous);
        self::assertStringStartsWith('Defuse\\Crypto\\Exception\\', $previous->getMessage());
        self::assertNull($previous->getPrevious());
    }

    private function catchException(callable $action): Throwable
    {
        try {
            $action();
        } catch (Throwable $e) {
            return $e;
        }
        self::fail('An exception was expected.');
    }

    private function assertCanaryAbsent(Throwable $e): void
    {
        for ($current = $e; $current !== null; $current = $current->getPrevious()) {
            self::assertStringNotContainsString(self::CANARY, $current->getMessage());
        }
        self::assertStringNotContainsString(self::CANARY, (string) $e);
    }
}
