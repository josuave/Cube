using Microsoft.AspNetCore.Mvc;

namespace AspireIdp.Identity.Controllers;

public sealed class HomeController : Controller
{
    public IActionResult Index() => View();
}
