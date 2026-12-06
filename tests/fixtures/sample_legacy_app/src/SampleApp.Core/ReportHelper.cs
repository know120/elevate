using System.Configuration;
using System.Drawing;

namespace SampleApp.Core
{
    public class ReportHelper
    {
        public string GetLogPath() => @"C:\Logs\sample.log";
        public string GetApiKey() => ConfigurationManager.AppSettings["ExternalApiKey"];
        public Size Measure(int w, int h) => new Size(w, h);
    }
}
