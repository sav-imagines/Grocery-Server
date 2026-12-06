using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.IdentityModel.Tokens;

namespace Grocery_Server.Services
{
    public class JwtService
    {
        public string GenerateToken(Models.User user, IConfiguration configuration)
        {
            List<Claim> claims = new List<Claim> { new Claim(ClaimTypes.NameIdentifier, user.Id) };

            SymmetricSecurityKey key = new SymmetricSecurityKey(JwtKeyService.Key);
            SigningCredentials creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
            DateTime expires = DateTime.UtcNow.AddDays(
                Convert.ToDouble(configuration["Jwt:ExpireDays"])
            );

            JwtSecurityToken token = new JwtSecurityToken(
                configuration["Jwt:Issuer"],
                configuration["Jwt:Issuer"],
                claims,
                expires: expires,
                signingCredentials: creds
            );
            return new JwtSecurityTokenHandler().WriteToken(token);
        }
    }
}
