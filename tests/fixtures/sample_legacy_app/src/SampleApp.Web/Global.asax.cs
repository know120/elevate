using System.Web.Mvc;
using System.Web.Routing;

namespace SampleApp.Web
{
    public class Global : System.Web.HttpApplication
    {
        protected void Application_Start()
        {
            RouteTable.Routes.MapRoute(name: "Default", url: "{controller}/{action}/{id}");
            GlobalFilters.Filters.Add(new HandleErrorAttribute());
        }
    }
}
