using System;

namespace Recast.Sample
{
    public static class Program
    {
        public static int CalculateFee(int cents)
        {
            return cents <= 0 ? 0 : (cents * 5) / 100;
        }

        public static void Main(string[] args)
        {
            int amount = args.Length > 0 && int.TryParse(args[0], out int parsed) ? parsed : 1000;
            Console.WriteLine($"Fee={CalculateFee(amount)}");
        }
    }
}
