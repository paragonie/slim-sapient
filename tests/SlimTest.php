<?php
namespace ParagonIE\Sapient\UnitTests\Adapter;

use ParagonIE\Sapient\Exception\InvalidMessageException;
use Slim\Http\{
    Request,
    Response
};
use ParagonIE\Sapient\Adapter\Slim;
use ParagonIE\Sapient\CryptographyKeys\{
    SealingPublicKey,
    SealingSecretKey,
    SharedAuthenticationKey,
    SharedEncryptionKey,
    SigningPublicKey,
    SigningSecretKey
};
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\StreamInterface;

#[CoversClass(Slim::class)]
class SlimTest extends TestCase
{
    /** @var Slim */
    protected $adapter;

    /** @var SealingSecretKey */
    protected $clientSealSecret;

    /** @var SealingPublicKey */
    protected $clientSealPublic;

    /** @var SealingSecretKey */
    protected $serverSealSecret;

    /** @var SealingPublicKey */
    protected $serverSealPublic;

    /** @var SigningSecretKey */
    protected $clientSignSecret;

    /** @var SigningPublicKey */
    protected $clientSignPublic;

    /** @var SigningSecretKey */
    protected $serverSignSecret;

    /** @var SigningPublicKey */
    protected $serverSignPublic;
    /** @var SharedAuthenticationKey */
    protected $sharedAuthenticationKey;

    /** @var SharedEncryptionKey */
    protected $sharedEncryptionKey;

    protected function setUp(): void
    {
        $this->adapter = new Slim();
        $this->clientSignSecret = SigningSecretKey::generate();
        $this->clientSignPublic = $this->clientSignSecret->getPublickey();

        $this->serverSignSecret = SigningSecretKey::generate();
        $this->serverSignPublic = $this->serverSignSecret->getPublickey();

        $this->clientSealSecret = SealingSecretKey::generate();
        $this->clientSealPublic = $this->clientSealSecret->getPublickey();

        $this->serverSealSecret = SealingSecretKey::generate();
        $this->serverSealPublic = $this->serverSealSecret->getPublickey();

        $this->sharedEncryptionKey = SharedEncryptionKey::generate();
        $this->sharedAuthenticationKey = SharedAuthenticationKey::generate();
    }

    /**
     * @throws InvalidMessageException
     */
    public function testReturnTypeForCreateRequest(): void
    {
        $this->assertInstanceOf(
            Request::class,
            $this->adapter->createSignedJsonRequest('POST', '/', [], $this->serverSignSecret)
        );
        $this->assertInstanceOf(
            Request::class,
            $this->adapter->createSealedJsonRequest('POST', '/', [], $this->serverSealPublic)
        );
        $this->assertInstanceOf(
            Request::class,
            $this->adapter->createSymmetricEncryptedJsonRequest('POST', '/', [], $this->sharedEncryptionKey)
        );
        $this->assertInstanceOf(
            Request::class,
            $this->adapter->createSymmetricAuthenticatedJsonRequest('POST', '/', [], $this->sharedAuthenticationKey)
        );
    }

    public function testReturnTypeForCreateResponse(): void
    {
        $this->assertInstanceOf(
            Response::class,
            $this->adapter->createSealedJsonResponse(200, [], $this->serverSealPublic)
        );
        $this->assertInstanceOf(
            Response::class,
            $this->adapter->createSignedJsonResponse(200, [], $this->serverSignSecret)
        );
        $this->assertInstanceOf(
            Response::class,
            $this->adapter->createSymmetricEncryptedJsonResponse(200, [], $this->sharedEncryptionKey)
        );
        $this->assertInstanceOf(
            Response::class,
            $this->adapter->createSymmetricAuthenticatedJsonResponse(200, [], $this->sharedAuthenticationKey)
        );
    }

    public function testStringToStream(): void
    {
        $this->assertInstanceOf(StreamInterface::class, $this->adapter->stringToStream('test'));
    }
}
