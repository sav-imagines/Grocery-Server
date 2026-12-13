using System.Text.Json.Serialization;

namespace Grocery_Server.Controllers.ItemController;

[method: JsonConstructor]
public record CategoryListDTO(Guid Id, string CategoryName, IEnumerable<ItemDisplayDTO> Items)
{
    public CategoryListDTO(Models.GroceryCategory category)
        : this(
            category.Id,
            category.CategoryName,
            category.Items.Select(item => new ItemDisplayDTO(item))
        ) { }
}
