package dev.nithish.privacyvault.dsar;

/** 409 Conflict: the request is not in a state that allows this action. */
public class IllegalDsarTransitionException extends RuntimeException {
    public IllegalDsarTransitionException() {
        super("This action is not possible in the request's current status.");
    }
}
