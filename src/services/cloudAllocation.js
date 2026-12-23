export class CloudAllocationError extends Error {
  constructor(message, missingClasses = []) {
    super(message);
    this.name = "CloudAllocationError";
    this.missingClasses = missingClasses;
  }
}

export function planCloudAssignments({
  selectedClasses,
  serviceCatalog,
  containers,
  cameraCount,
}) {
  const servicesById = new Map(
    serviceCatalog.map((service) => [service.service_id, service])
  );
  const requiredServices = [...new Set(selectedClasses)].map((serviceId) => {
    const service = servicesById.get(serviceId);
    if (!service) {
      throw new CloudAllocationError(`Unknown service in subscription: ${serviceId}`, [serviceId]);
    }
    return service;
  });
  const remaining = new Set(requiredServices.map((service) => service.service_id));
  const assignments = new Map();

  while (remaining.size > 0) {
    const candidates = containers
      .filter((container) =>
        container.enabled &&
        container.health_status === "healthy" &&
        Number(container.available_camera_count) >= cameraCount
      )
      .map((container) => {
        const supported = new Set(
          (container.supported_classes || []).filter((inferenceClass) =>
            (container.reported_classes || []).includes(inferenceClass)
          )
        );
        const covered = requiredServices.filter(
          (service) => remaining.has(service.service_id) && supported.has(service.inference_class)
        );
        return { container, covered };
      })
      .filter((candidate) => candidate.covered.length > 0)
      .sort((a, b) =>
        b.covered.length - a.covered.length ||
        Number(b.container.is_current_assignment) - Number(a.container.is_current_assignment) ||
        Number(a.container.available_camera_count) - Number(b.container.available_camera_count) ||
        String(a.container.id).localeCompare(String(b.container.id))
      );

    const selected = candidates[0];
    if (!selected) {
      const servicesWithCapacity = new Set(
        containers
          .filter((container) =>
            container.enabled &&
            container.health_status === "healthy" &&
            Number(container.available_camera_count) >= cameraCount
          )
          .flatMap((container) =>
            (container.supported_classes || []).filter((inferenceClass) =>
              (container.reported_classes || []).includes(inferenceClass)
            )
          )
      );
      const missingClasses = requiredServices
        .filter((service) =>
          remaining.has(service.service_id) &&
          !servicesWithCapacity.has(service.inference_class)
        )
        .map((service) => service.service_id);
      if (!missingClasses.length) {
        throw new CloudAllocationError(
          "Healthy cloud containers do not have enough camera capacity for all requested services",
          [...remaining]
        );
      }
      throw new CloudAllocationError(
        "No healthy cloud container provides every requested inference service",
        missingClasses
      );
    }

    const assignment = assignments.get(selected.container.id) || {
      container_id: selected.container.id,
      classes: [],
    };
    for (const service of selected.covered) {
      remaining.delete(service.service_id);
      assignment.classes.push(service.service_id);
    }
    assignments.set(selected.container.id, assignment);
  }

  return [...assignments.values()].map((assignment) => ({
    ...assignment,
    classes: assignment.classes.sort(),
    camera_count: cameraCount,
  }));
}
