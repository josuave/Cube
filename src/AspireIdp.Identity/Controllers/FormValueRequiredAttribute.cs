using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.ActionConstraints;

namespace AspireIdp.Identity.Controllers;

/// <summary>Routes a POST to an action only when the named form field is present (accept vs. deny buttons).</summary>
public sealed class FormValueRequiredAttribute(string name) : ActionMethodSelectorAttribute
{
    public override bool IsValidForRequest(RouteContext context, ActionDescriptor action)
    {
        var request = context.HttpContext.Request;
        if (!HttpMethods.IsPost(request.Method) || string.IsNullOrEmpty(request.ContentType) ||
            !request.ContentType.StartsWith("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        return !string.IsNullOrEmpty(request.Form[name]);
    }
}
