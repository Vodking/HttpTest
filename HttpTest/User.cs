using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace HttpTest
{
    internal class User
    {
        public int Id { get; set; }
        public string UserName { get; set; } = string.Empty;
        [JsonIgnore] public byte[] PasswordHash { get; set; } = Array.Empty<byte>();
        [JsonIgnore] public byte[] PasswordSalt { get; set; } = Array.Empty<byte>();
    }
}
