using System.Security.Cryptography;

public static class JwtKeyService
{
    // private static readonly string dirPath = "/etc/Grocery-Server/";
    private static readonly string filePath = "/etc/Grocery-Server/jwtkey";

    public static byte[] Key
    {
        get
        {
            // if (!Directory.Exists(dirPath))
            //     Directory.CreateDirectory(dirPath);
            if (File.Exists(filePath))
                return File.ReadAllBytes(filePath);

            using (var fileStream = File.Create(filePath))
            {
                byte[] bytes = RandomNumberGenerator.GetBytes(256);
                fileStream.Write(bytes, 0, 256);
                return bytes;
            }
        }
    }
}
