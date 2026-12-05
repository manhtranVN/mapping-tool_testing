import MappingWorkspace from "../../components/MappingWorkspace";

export default async function EngagementPage({
  params,
}: {
  params: Promise<{ profileId: string }>;
}) {
  const { profileId } = await params;
  return <MappingWorkspace initialProfileId={Number(profileId)} />;
}
