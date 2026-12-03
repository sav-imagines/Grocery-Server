using System.Text.Json.Serialization;
using Grocery_Server.Models;

namespace Grocery_Server.Controllers.RequestController;

[method: JsonConstructor]
public record RequestListItemDTO(Guid ItemId, ushort Quantity)
{
    public RequestListItemDTO(RequestListItem item)
        : this(item.ItemId, item.Quantity) { }
}
