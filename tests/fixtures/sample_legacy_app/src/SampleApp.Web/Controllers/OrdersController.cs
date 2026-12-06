using System.Web.Http;

namespace SampleApp.Web.Controllers
{
    [RoutePrefix("api/orders")]
    [Authorize(Roles = "Admin")]
    public class OrdersController : ApiController
    {
        [HttpGet]
        [Route("")]
        public IHttpActionResult GetAll()
        {
            return Ok(new[] { "order-1" });
        }

        [HttpPost]
        [Route("")]
        public IHttpActionResult CreateOrder()
        {
            return Ok();
        }
    }
}
