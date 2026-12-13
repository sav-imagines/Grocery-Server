using System.Text.Json.Serialization;

namespace Grocery_Server.Controllers.Category;

[method: JsonConstructor]
public record CategoryDisplayDTO(Guid Id, string Name)
{
    public CategoryDisplayDTO(Models.GroceryCategory category)
        : this(category.Id, category.CategoryName) { }
}
