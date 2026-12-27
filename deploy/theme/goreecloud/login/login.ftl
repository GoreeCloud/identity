<#-- Adapted from Keycloak 26.8.4, theme/keycloak.v2/login/login.ftl (Apache-2.0). Changed: the passkey comes first, and a movement while the app opens. -->
<#import "template.ftl" as layout>
<#import "field.ftl" as field>
<#import "buttons.ftl" as buttons>
<#import "social-providers.ftl" as identityProviders>
<#import "passkeys.ftl" as passkeys>
<#import "opening.ftl" as opening>
<#assign refused = messagesPerField.existsError('username','password')>
<@layout.registrationLayout displayMessage=!refused opens=opening.app?has_content; section>
    <#if section = "header">
        ${msg("loginAccountTitle")}
    <#elseif section = "form">
        <p class="lead">${msg("signInLead")}</p>
        <@passkeys.conditionalUIData />
        <#if realm.password>
            <#if enableWebAuthnConditionalUI?has_content><p class="or"><span>${msg("orPassword")}</span></p></#if>
            <form id="kc-form-login" class="${properties.kcFormClass!}<#if refused> refused</#if>" onsubmit="login.disabled = true; return true;" action="${url.loginAction}" method="post" novalidate="novalidate">
                <#if !usernameHidden??>
                    <#assign label>
                        <#if !realm.loginWithEmailAllowed>${msg("username")}<#elseif !realm.registrationEmailAsUsername>${msg("usernameOrEmail")}<#else>${msg("email")}</#if>
                    </#assign>
                    <#-- Focus only after a refusal. On a phone, the keyboard would cover the passkey button. -->
                    <@field.input name="username" label=label error=messagesPerField.getFirstError('username','password')
                        autofocus=refused autocomplete="${(enableWebAuthnConditionalUI?has_content)?then('username webauthn', 'username')}" value=login.username!'' />
                </#if>
                <@field.password name="password" label=msg("password") error="" forgotPassword=realm.resetPasswordAllowed autofocus=usernameHidden?? autocomplete="current-password">
                    <#if realm.rememberMe && !usernameHidden??>
                        <@field.checkbox name="rememberMe" label=msg("rememberMe") value=login.rememberMe?? />
                    </#if>
                </@field.password>
                <input type="hidden" id="id-hidden-input" name="credentialId" <#if auth.selectedCredential?has_content>value="${auth.selectedCredential}"</#if>/>
                <@buttons.button id="kc-login" name="login" label="signInWithPassword" type="secondary"/>
            </form>
        </#if>
        <p class="help">${msg("cannotGetIn")}</p>
        <#if opening.app?has_content><@opening.scene/></#if>
    <#elseif section = "socialProviders">
        <#if realm.password && social.providers?? && social.providers?has_content>
            <@identityProviders.show social=social/>
        </#if>
    </#if>
</@layout.registrationLayout>
