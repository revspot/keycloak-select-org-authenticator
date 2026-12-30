package io.github.revspot.keycloak.selectorg;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.models.OrganizationModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.sessions.AuthenticationSessionModel;

public class OrganizationSessionHelper {

    private static final Logger log = Logger.getLogger(OrganizationSessionHelper.class);

    /**
     * User session note holding the number of enabled organizations the user is a member of. Map it into the token
     * with a "User session note" mapper, so that a client can decide whether to offer "Switch organization".
     */
    public static final String ORGANIZATION_COUNT_NOTE = "kc.org.count";

    static String getOrganizationId(UserSessionModel userSession) {
        return userSession.getNote(OrganizationModel.ORGANIZATION_ATTRIBUTE);
    }

    static String getOrganizationName(UserSessionModel userSession) {
        return userSession.getNote(OrganizationModel.ORGANIZATION_NAME_ATTRIBUTE);
    }

    static void setSelectedOrganization(AuthenticationFlowContext context, String orgId, String orgName) {
        log.info("Select organization: " + orgId + " - " + orgName);
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        authSession.setAuthNote(OrganizationModel.ORGANIZATION_ATTRIBUTE, orgId);
        authSession.setClientNote(OrganizationModel.ORGANIZATION_ATTRIBUTE, orgId);
        authSession.setAuthNote(OrganizationModel.ORGANIZATION_NAME_ATTRIBUTE, orgName);
        // additionally add to the user session so that CookieOrganizationAuthenticator could recover from the previous session (e.g., on page reload)
        authSession.setUserSessionNote(OrganizationModel.ORGANIZATION_ATTRIBUTE, orgId);
        authSession.setUserSessionNote(OrganizationModel.ORGANIZATION_NAME_ATTRIBUTE, orgName);
    }

    static void setOrganizationCount(AuthenticationFlowContext context, int count) {
        context.getAuthenticationSession().setUserSessionNote(ORGANIZATION_COUNT_NOTE, String.valueOf(count));
    }
}
