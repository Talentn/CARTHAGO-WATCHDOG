using System.IO;
using UnrealBuildTool;

// Links the two SDK libraries from Source/ThirdParty/Carthago (see the README there).
// The client library is linked on Win64 only: the client SDK's scans are Windows code. The
// game-server library is linked on Win64 and Linux, for dedicated servers on either.
public class CarthagoWatchdog : ModuleRules
{
    public CarthagoWatchdog(ReadOnlyTargetRules Target) : base(Target)
    {
        PCHUsage = PCHUsageMode.UseExplicitOrSharedPCHs;
        PublicDependencyModuleNames.AddRange(new[] { "Core", "CoreUObject", "Engine", "DeveloperSettings" });

        string sdk = Path.Combine(ModuleDirectory, "..", "ThirdParty", "Carthago");
        PublicSystemIncludePaths.Add(Path.Combine(sdk, "include"));

        if (Target.Platform == UnrealTargetPlatform.Win64)
        {
            string dir = Path.Combine(sdk, "Win64");
            foreach (string lib in new[] { "carthago_sentinel", "carthago_gameserver" })
            {
                PublicAdditionalLibraries.Add(Path.Combine(dir, lib + ".dll.lib"));
                PublicDelayLoadDLLs.Add(lib + ".dll");
                RuntimeDependencies.Add("$(BinaryOutputDir)/" + lib + ".dll", Path.Combine(dir, lib + ".dll"));
            }
            PublicDefinitions.Add("WITH_CARTHAGO_CLIENT=1");
        }
        else if (Target.Platform == UnrealTargetPlatform.Linux)
        {
            string so = Path.Combine(sdk, "Linux", "libcarthago_gameserver.so");
            PublicAdditionalLibraries.Add(so);
            RuntimeDependencies.Add("$(BinaryOutputDir)/libcarthago_gameserver.so", so);
            PublicDefinitions.Add("WITH_CARTHAGO_CLIENT=0");
        }
    }
}
