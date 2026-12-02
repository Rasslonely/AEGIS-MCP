import type React from "react";
import { AbsoluteFill, Sequence } from "remotion";
import { SfxTrack, VoiceoverTrack } from "./MotionKit";
import { Scene01Hook } from "./scenes/Scene01Hook";
import { Scene02Architecture } from "./scenes/Scene02Architecture";
import { Scene03HowToUse } from "./scenes/Scene03HowToUse";
import { Scene04SplitAttack } from "./scenes/Scene04SplitAttack";
import { Scene05CrucibleProof } from "./scenes/Scene05CrucibleProof";
import { Scene06Outro } from "./scenes/Scene06Outro";
import { COLORS, SCENES } from "./theme";

export const AegisDemoVideo: React.FC = () => {
	return (
		<AbsoluteFill style={{ backgroundColor: COLORS.ground }}>
			<VoiceoverTrack />
			<SfxTrack />

			<Sequence
				name={SCENES.hook.id}
				from={SCENES.hook.start}
				durationInFrames={SCENES.hook.duration}
			>
				<Scene01Hook />
			</Sequence>

			<Sequence
				name={SCENES.architecture.id}
				from={SCENES.architecture.start}
				durationInFrames={SCENES.architecture.duration}
			>
				<Scene02Architecture />
			</Sequence>

			<Sequence
				name={SCENES.howToUse.id}
				from={SCENES.howToUse.start}
				durationInFrames={SCENES.howToUse.duration}
			>
				<Scene03HowToUse />
			</Sequence>

			<Sequence
				name={SCENES.splitAttack.id}
				from={SCENES.splitAttack.start}
				durationInFrames={SCENES.splitAttack.duration}
			>
				<Scene04SplitAttack />
			</Sequence>

			<Sequence
				name={SCENES.crucibleProof.id}
				from={SCENES.crucibleProof.start}
				durationInFrames={SCENES.crucibleProof.duration}
			>
				<Scene05CrucibleProof />
			</Sequence>

			<Sequence
				name={SCENES.outro.id}
				from={SCENES.outro.start}
				durationInFrames={SCENES.outro.duration}
			>
				<Scene06Outro />
			</Sequence>
		</AbsoluteFill>
	);
};
