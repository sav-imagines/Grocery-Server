using System.Text.Json.Serialization;

namespace Grocery_Server.Controllers.ItemController;

[method: JsonConstructor]
public record ItemDisplayDTO(Guid Id, string Name)
{
    public ItemDisplayDTO(Models.GroceryItem item)
        : this(item.Id, item.ItemName) { }
}
