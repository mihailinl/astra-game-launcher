using System;
using System.IO;
using System.Reflection;

namespace AstraDoorstop3
{
    /// <summary>
    /// What a Doorstop 3 host runs: it invokes the first static method named "Main" of its target
    /// assembly. BepInEx 5.4.23's preloader is built for Doorstop 4 (its entry is
    /// Doorstop.Entrypoint.Start()), so this shim, beside it, is the target and calls that entry.
    /// Doorstop 3.4 sets the same DOORSTOP_* variables the preloader reads.
    /// </summary>
    public static class Entrypoint
    {
        // The only method named Main in this assembly.
        public static void Main(string[] args)
        {
            string folder = null;
            try
            {
                folder = Path.GetDirectoryName(typeof(Entrypoint).Assembly.Location);
                Assembly preloader = Assembly.LoadFrom(Path.Combine(folder, "BepInEx.Preloader.dll"));
                Type entry = preloader.GetType("Doorstop.Entrypoint", true);
                MethodInfo start = entry.GetMethod("Start", BindingFlags.Public | BindingFlags.Static, null, Type.EmptyTypes, null);
                if (start == null)
                    throw new MissingMethodException("Doorstop.Entrypoint.Start()");
                start.Invoke(null, null);
            }
            catch (Exception e)
            {
                Log(folder, e);
            }
        }

        private static void Log(string folder, Exception e)
        {
            try
            {
                string dir = folder == null ? "." : Path.Combine(folder, "..");
                File.WriteAllText(Path.Combine(dir, "astra-doorstop3-entry.log"), e.ToString());
            }
            catch
            {
            }
        }
    }
}
