<#-- Adapted from Keycloak 26.8.4, theme/keycloak.v2/login/login-update-password.ftl (Apache-2.0). Changed: the words. -->
<#import "template.ftl" as layout>
<#import "password-commons.ftl" as passwordCommons>
<#import "field.ftl" as field>
<#import "buttons.ftl" as buttons>
<#import "password-validation.ftl" as validator>
<@layout.registrationLayout bodyClass="plain" displayMessage=(message?has_content && message.type != 'warning' && !messagesPerField.existsError('password','password-confirm')); section>
    <#if section = "step">
        <#if !isAppInitiatedAction??><p class="step">${msg("setupStep", "1")}</p></#if>
    <#elseif section = "header">
        ${msg("updatePasswordTitle")}
    <#elseif section = "form">
        <p class="lead"><#if passwordPolicies.length??>${msg("passwordLead", passwordPolicies.length?c)}</#if> ${msg("passwordAdvice")}</p>
        <form id="kc-passwd-update-form" class="${properties.kcFormClass!}" onsubmit="login.disabled = true; return true;" action="${url.loginAction}" method="post" novalidate="novalidate">
            <@field.password name="password-new" label=msg("passwordNew") fieldName="password" autocomplete="new-password" autofocus=true />
            <@field.password name="password-confirm" label=msg("passwordConfirm") autocomplete="new-password" />
            <#if isAppInitiatedAction??><@passwordCommons.logoutOtherSessions/></#if>
            <@buttons.button id="kc-submit" name="login" label="savePassword"/>
            <#if isAppInitiatedAction??><button type="submit" class="quiet" id="kc-cancel" name="cancel-aia" value="true">${msg("doCancel")}</button></#if>
        </form>
        <@validator.templates/>
        <@validator.script field="password-new"/>
    </#if>
</@layout.registrationLayout>
