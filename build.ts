import fs from "fs/promises";

await fs.rm("./module", { recursive: true, force: true });

const build = await Bun.build({
	entrypoints: ["./src/oidc.ts"],
	outdir: "./module",
	target: "browser",
	format: "esm",
	naming: { entry: "[name].js" },
	dts: true,
});
if (!build.success) throw new AggregateError(build.logs, "Build failed");

await fs.rm("./module/oidc.aot.ts", { force: true });
