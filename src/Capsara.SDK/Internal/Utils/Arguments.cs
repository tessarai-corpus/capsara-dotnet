using Capsara.SDK.Exceptions;

namespace Capsara.SDK.Internal.Utils
{
    /// <summary>The refusal of a required argument that is null, the same in every SDK.</summary>
    internal static class Arguments
    {
        /// <summary>Refuses the argument when it is null.</summary>
        /// <param name="name">The argument's neutral name.</param>
        /// <param name="value">Its value.</param>
        /// <exception cref="CapsaraException">VALIDATION_ERROR, reason MISSING_ARGUMENT.</exception>
        public static void Require(string name, object? value)
        {
            if (value == null)
            {
                throw CapsaraException.MissingArgument(name);
            }
        }

        /// <summary>Refuses the first of two arguments, in order, that is null.</summary>
        /// <param name="name1">The first argument's name.</param>
        /// <param name="value1">Its value.</param>
        /// <param name="name2">The second argument's name.</param>
        /// <param name="value2">Its value.</param>
        /// <exception cref="CapsaraException">VALIDATION_ERROR, reason MISSING_ARGUMENT.</exception>
        public static void Require(string name1, object? value1, string name2, object? value2)
        {
            Require(name1, value1);
            Require(name2, value2);
        }

        /// <summary>Refuses the first of three arguments, in order, that is null.</summary>
        /// <param name="name1">The first argument's name.</param>
        /// <param name="value1">Its value.</param>
        /// <param name="name2">The second argument's name.</param>
        /// <param name="value2">Its value.</param>
        /// <param name="name3">The third argument's name.</param>
        /// <param name="value3">Its value.</param>
        /// <exception cref="CapsaraException">VALIDATION_ERROR, reason MISSING_ARGUMENT.</exception>
        public static void Require(string name1, object? value1, string name2, object? value2, string name3, object? value3)
        {
            Require(name1, value1);
            Require(name2, value2);
            Require(name3, value3);
        }
    }
}
