using System.Data.Entity;

namespace SampleApp.Data
{
    public class AppDbContext : DbContext
    {
        public AppDbContext() : base("DefaultConnection") { }
        protected override void OnModelCreating(DbModelBuilder modelBuilder) { }
    }
}
