package io.github.authzenenforcer.core;

/**
 * Thrown when a DPoP proof (RFC 9449) cannot be created, for example because signing failed.
 *
 * <p>A request whose proof cannot be created is not sent; callers must treat this as a deny.
 */
public final class DpopException extends AuthZenException {

    private static final long serialVersionUID = 1L;

    /**
     * Creates a new exception.
     *
     * @param message description of the problem
     */
    public DpopException(String message) {
        super(message);
    }

    /**
     * Creates a new exception with a cause.
     *
     * @param message description of the problem
     * @param cause   the underlying cause
     */
    public DpopException(String message, Throwable cause) {
        super(message, cause);
    }
}
