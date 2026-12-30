/*
 * Copyright 2024 Revspot AI
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.github.revspot.keycloak.selectorg;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.OrganizationModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.organization.OrganizationProvider;

import java.util.Comparator;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Post-authentication organization selector for Keycloak.
 *
 * <p>When added to a browser authentication flow (typically after credential/OTP
 * verification), this authenticator queries the user's Keycloak Organization
 * memberships and:</p>
 *
 * <ul>
 *   <li><b>0 orgs</b> — denies access (user must belong to at least one organization)</li>
 *   <li><b>1 org</b> — auto-selects, no picker shown</li>
 *   <li><b>2+ orgs</b> — renders {@code select-organization.ftl} for the user to pick</li>
 * </ul>
 *
 * <p>The selected organization ID is stored in the authentication session notes
 * ({@code kc.org}) so downstream token mappers (e.g. Organization Membership mapper)
 * can include it in the issued token.</p>
 */
public class SelectOrganizationAuthenticator implements Authenticator {

    private static final Logger log = Logger.getLogger(SelectOrganizationAuthenticator.class);
    private static final String ORG_ATTRIBUTE_LOGO_URL = "logoUrl";

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        UserModel user = context.getUser();
        if (user == null) {
            context.success();
            return;
        }

        RealmModel realm = context.getRealm();
        if (!realm.isOrganizationsEnabled()) {
            log.info("No organization enabled");
            context.success();
            return;
        }

        if (context.getSession().getProvider(OrganizationProvider.class) == null) {
            log.info("No organization provider found");
            context.success();
            return;
        }

        startSelection(context);
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        processSelection(context);
    }

    /**
     * Auto-selects the user's single organization, or renders the organization picker if the user is a member of
     * several organizations. Also used by {@link CookieOrganizationAuthenticator} to switch the organization of an
     * existing SSO session.
     */
    void startSelection(AuthenticationFlowContext context) {
        UserModel user = context.getUser();
        List<OrganizationModel> orgs = getEnabledOrganizations(context, user);
        log.info("User " + user.getUsername() + " is assigned to organizations: " + orgs.stream().map(OrganizationModel::getName).collect(Collectors.joining(", ")));

        OrganizationSessionHelper.setOrganizationCount(context, orgs.size());

        if (orgs.isEmpty()) {
            context.failure(AuthenticationFlowError.ACCESS_DENIED);
            return;
        }

        if (orgs.size() == 1) {
            OrganizationModel selectedOrg = orgs.getFirst();
            OrganizationSessionHelper.setSelectedOrganization(context, selectedOrg.getId(), selectedOrg.getName());
            context.success();
            return;
        }

        // Multiple orgs — show picker
        showOrgPicker(context, user, orgs);
    }

    /**
     * Handles the submitted organization picker form.
     */
    void processSelection(AuthenticationFlowContext context) {
        MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();
        String selectedOrgAlias = formData.getFirst("kc.org");

        if (selectedOrgAlias == null || selectedOrgAlias.isBlank()) {
            startSelection(context);
            return;
        }

        UserModel user = context.getUser();
        OrganizationModel selectedOrg = getEnabledOrganizations(context, user).stream()
                .filter(org -> selectedOrgAlias.equals(org.getAlias()) || selectedOrgAlias.equals(org.getName()))
                .findFirst()
                .orElse(null);

        if (selectedOrg == null) {
            context.failure(AuthenticationFlowError.ACCESS_DENIED);
            return;
        }

        OrganizationSessionHelper.setSelectedOrganization(context, selectedOrg.getId(), selectedOrg.getName());
        context.success();
    }

    private static List<OrganizationModel> getEnabledOrganizations(AuthenticationFlowContext context, UserModel user) {
        OrganizationProvider orgProvider = context.getSession().getProvider(OrganizationProvider.class);
        return orgProvider.getByMember(user)
                .filter(OrganizationModel::isEnabled)
                .collect(Collectors.toList());
    }

    private void showOrgPicker(AuthenticationFlowContext context, UserModel user,
                               List<OrganizationModel> orgs) {
        LoginFormsProvider form = context.form();

        List<OrgBean> orgBeans = orgs.stream()
                .map(o -> new OrgBean(o.getName(), o.getAlias(), getLogoUrl(o)))
                .sorted(Comparator.comparing(OrgBean::getName))
                .collect(Collectors.toList());

        form.setAttribute("organizations", orgBeans);
        form.setAttribute("username", user.getEmail() != null ? user.getEmail() : user.getUsername());

        Response challenge = form.createForm("select-organization-post-auth.ftl");
        context.challenge(challenge);
    }

    private static String getLogoUrl(OrganizationModel o) {
        List<String> logoUrl = o.getAttributes().get(ORG_ATTRIBUTE_LOGO_URL);
        return logoUrl != null && !logoUrl.isEmpty() && !logoUrl.getFirst().trim().isEmpty() ? logoUrl.getFirst() : null;
    }

    @Override
    public boolean requiresUser() {
        return true;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return realm.isOrganizationsEnabled();
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
        // No required actions
    }

    @Override
    public void close() {
        // No resources to close
    }

    /**
     * Simple POJO exposed to the FreeMarker template.
     */
    public static class OrgBean {
        private final String name;
        private final String alias;
        private final String logoUrl;

        public OrgBean(String name, String alias, String logoUrl) {
            this.name = name;
            this.alias = alias;
            this.logoUrl = logoUrl;
        }

        public String getName() {
            return name;
        }

        @SuppressWarnings("unused")
        public String getAlias() {
            return alias;
        }

        @SuppressWarnings("unused")
        public String getLogoUrl() {
            return logoUrl;
        }
    }
}
