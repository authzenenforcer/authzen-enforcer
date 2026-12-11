package io.github.authzenenforcer.core.internal.client;

import io.github.authzenenforcer.core.PdpProtocolException;
import io.github.authzenenforcer.core.internal.text.LogText;
import io.github.authzenenforcer.core.model.PdpMetadata;

import java.net.URI;
import java.util.Optional;

/**
 * Decides whether PDP metadata may be used: it must name the PDP it was fetched for, and its
 * endpoints must be usable URLs that keep the protection the PDP identifier promises.
 */
final class MetadataVerifier {

    private MetadataVerifier() {
    }

    /**
     * Checks that metadata belongs to the PDP and that its endpoints can be used.
     *
     * @param metadata   the metadata as received
     * @param identifier the PDP identifier the metadata was fetched for
     * @param location   the URL the metadata was fetched from, for error messages
     * @return the metadata
     * @throws PdpProtocolException if the metadata must not be used
     */
    static PdpMetadata verify(PdpMetadata metadata, URI identifier, URI location) {
        if (!metadata.getPolicyDecisionPoint().equals(identifier.toString())) {
            throw new PdpProtocolException("PDP metadata at " + location + " is for policy_decision_point "
                    + LogText.of(metadata.getPolicyDecisionPoint()) + ", not " + identifier);
        }
        check("access_evaluation_endpoint", Optional.of(metadata.getAccessEvaluationEndpoint()), identifier, location);
        check("access_evaluations_endpoint", metadata.getAccessEvaluationsEndpoint(), identifier, location);
        check("search_subject_endpoint", metadata.getSearchSubjectEndpoint(), identifier, location);
        check("search_resource_endpoint", metadata.getSearchResourceEndpoint(), identifier, location);
        check("search_action_endpoint", metadata.getSearchActionEndpoint(), identifier, location);
        return metadata;
    }

    private static void check(String name, Optional<URI> endpoint, URI identifier, URI location) {
        if (endpoint.isEmpty()) {
            return;
        }
        try {
            Urls.check(endpoint.get(), name);
        } catch (IllegalArgumentException e) {
            throw new PdpProtocolException("PDP metadata at " + location + ": " + e.getMessage(), e);
        }
        // Credentials must not lose the protection the PDP identifier promises
        if (Urls.isHttps(identifier) && !Urls.isHttps(endpoint.get())) {
            throw new PdpProtocolException("PDP metadata at " + location + ": " + name
                    + " uses plain HTTP, but the PDP is identified by an https URL");
        }
    }
}
