<?php

declare(strict_types=1);

namespace Ixbox\LaravelEdgeIdentity;

use Illuminate\Auth\Events\Authenticated;
use Illuminate\Auth\GuardHelpers;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Guard;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Http\Request;
use Illuminate\Support\Traits\Macroable;
use Ixbox\EdgeIdentity\Exception\AuthenticationException;
use Ixbox\EdgeIdentity\Exception\TokenMissingException;
use Ixbox\EdgeIdentity\Identity;
use Ixbox\EdgeIdentity\Request\ProxyRequest;
use Ixbox\EdgeIdentity\Source\SourceInterface;
use Ixbox\LaravelEdgeIdentity\Contracts\UserProvisioner;
use Ixbox\LaravelEdgeIdentity\Events\IdentityRejected;
use Ixbox\LaravelEdgeIdentity\Events\UserNotFound;
use Ixbox\LaravelEdgeIdentity\Exceptions\EmailNotVerifiedException;
use Psr\Log\LoggerInterface;

/**
 * Stateless guard: every request is authenticated from the headers the edge
 * adds (the edge sends them on every request, so no session is needed).
 *
 * user() returns null when there is no credential, when the credential is
 * rejected, or when no application user matches. identity() tells these
 * cases apart.
 */
class EdgeIdentityGuard implements Guard
{
    use GuardHelpers;
    use Macroable;

    private bool $resolved = false;

    private ?Identity $identity = null;

    private ?AuthenticationException $failure = null;

    public function __construct(
        private readonly string $name,
        private readonly SourceInterface $source,
        UserProvider $provider,
        private Request $request,
        private readonly ?Dispatcher $events = null,
        private readonly ?LoggerInterface $logger = null,
        private readonly string $logLevel = 'warning',
        private readonly string $identifierClaim = 'email',
        private readonly string $userColumn = 'email',
        private readonly bool $requireVerifiedEmail = true,
        private readonly ?UserProvisioner $provisioner = null,
    ) {
        $this->provider = $provider;
    }

    public function user(): ?Authenticatable
    {
        if ($this->user !== null || $this->resolved) {
            return $this->user;
        }
        $this->resolved = true;

        $identity = $this->identity();
        if ($identity === null) {
            return null;
        }

        $user = $this->findUser($identity);
        if ($user === null) {
            $this->events?->dispatch(new UserNotFound($this->name, $identity));

            return null;
        }

        $this->user = $user;
        $this->events?->dispatch(new Authenticated($this->name, $user));

        return $user;
    }

    /**
     * The verified identity from the edge, even when no application user
     * matches it. null when no credential was sent or it was rejected.
     */
    public function identity(): ?Identity
    {
        if ($this->identity !== null || $this->failure !== null) {
            return $this->identity;
        }

        try {
            $identity = $this->source->authenticate(ProxyRequest::fromHttpFoundation($this->request));
            $this->assertEmailVerified($identity);
            $this->identity = $identity;
        } catch (TokenMissingException $e) {
            $this->failure = $e;
        } catch (AuthenticationException $e) {
            $this->failure = $e;
            $this->logger?->log($this->logLevel, 'edge-identity: credential rejected', [
                'guard' => $this->name,
                'type' => (new \ReflectionClass($e))->getShortName(),
                'reason' => $e->reason(),
                'message' => $e->getMessage(),
            ]);
            $this->events?->dispatch(new IdentityRejected($this->name, $e));
        }

        return $this->identity;
    }

    /** Why identity() is null: TokenMissingException when nothing was sent, another subclass when rejected. */
    public function failure(): ?AuthenticationException
    {
        $this->identity();

        return $this->failure;
    }

    /**
     * Credentials come from the edge only; there is nothing to validate.
     *
     * @param array<string, mixed> $credentials
     */
    public function validate(array $credentials = []): bool
    {
        return false;
    }

    public function setUser(Authenticatable $user): static
    {
        $this->user = $user;
        $this->resolved = true;

        return $this;
    }

    public function forgetUser(): static
    {
        $this->user = null;
        $this->resolved = true;

        return $this;
    }

    /** Called by the container when the request is rebound (Octane, tests). */
    public function setRequest(Request $request): static
    {
        $this->request = $request;
        $this->user = null;
        $this->resolved = false;
        $this->identity = null;
        $this->failure = null;

        return $this;
    }

    public function getRequest(): Request
    {
        return $this->request;
    }

    public function getName(): string
    {
        return $this->name;
    }

    private function findUser(Identity $identity): ?Authenticatable
    {
        $value = match ($this->identifierClaim) {
            'email' => $identity->email(),
            'sub' => $identity->sub(),
            'username' => $identity->username(),
            default => $identity->claim($this->identifierClaim),
        };
        if (!is_string($value) || $value === '') {
            return null;
        }

        $user = $this->provider->retrieveByCredentials([$this->userColumn => $value]);
        if ($user === null && $this->provisioner !== null) {
            $user = $this->provisioner->provision($identity, $this->provider);
        }

        return $user;
    }

    private function assertEmailVerified(Identity $identity): void
    {
        if ($this->requireVerifiedEmail && $this->identifierClaim === 'email' && $identity->emailVerified() === false) {
            throw new EmailNotVerifiedException('email_not_verified', 'The identity provider reports the email address as unverified.');
        }
    }
}
