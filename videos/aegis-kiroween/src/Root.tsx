import "./fonts";
import type React from "react";
import { Composition } from "remotion";
import { AegisDemoVideo } from "./AegisDemoVideo";
import { Scene01Hook } from "./scenes/Scene01Hook";
import { Scene02Architecture } from "./scenes/Scene02Architecture";
import { Scene03HowToUse } from "./scenes/Scene03HowToUse";
import { Scene04SplitAttack } from "./scenes/Scene04SplitAttack";
import { Scene05CrucibleProof } from "./scenes/Scene05CrucibleProof";
import { Scene06Outro } from "./scenes/Scene06Outro";
import { FPS, HEIGHT, SCENES, TOTAL_FRAMES, WIDTH } from "./theme";

export const RemotionRoot: React.FC = () => {
	return (
		<>
			<Composition
				id="AegisKiroweenDemo"
				component={AegisDemoVideo}
				durationInFrames={TOTAL_FRAMES}
				fps={FPS}
				width={WIDTH}
				height={HEIGHT}
			/>

			<Composition
				id="Scene01Hook"
				component={Scene01Hook}
				durationInFrames={SCENES.hook.duration}
				fps={FPS}
				width={WIDTH}
				height={HEIGHT}
			/>

			<Composition
				id="Scene02Architecture"
				component={Scene02Architecture}
				durationInFrames={SCENES.architecture.duration}
				fps={FPS}
				width={WIDTH}
				height={HEIGHT}
			/>

			<Composition
				id="Scene03HowToUse"
				component={Scene03HowToUse}
				durationInFrames={SCENES.howToUse.duration}
				fps={FPS}
				width={WIDTH}
				height={HEIGHT}
			/>

			<Composition
				id="Scene04SplitAttack"
				component={Scene04SplitAttack}
				durationInFrames={SCENES.splitAttack.duration}
				fps={FPS}
				width={WIDTH}
				height={HEIGHT}
			/>

			<Composition
				id="Scene05CrucibleProof"
				component={Scene05CrucibleProof}
				durationInFrames={SCENES.crucibleProof.duration}
				fps={FPS}
				width={WIDTH}
				height={HEIGHT}
			/>

			<Composition
				id="Scene06Outro"
				component={Scene06Outro}
				durationInFrames={SCENES.outro.duration}
				fps={FPS}
				width={WIDTH}
				height={HEIGHT}
			/>
		</>
	);
};
